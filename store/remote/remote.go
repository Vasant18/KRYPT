// Package remote is a store.Store over kryptd's HTTPS API. The connection is
// TLS 1.3 with the hybrid X25519 and ML-KEM-768 key exchange and nothing else,
// and the server's certificate is trusted only if it is the pinned one.
package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/store"
)

var (
	// ErrUnauthorized means the server did not accept the token.
	ErrUnauthorized = errors.New("remote: the server did not accept the token")
	// ErrNotPostQuantum means the connection did not use the hybrid key
	// exchange.
	ErrNotPostQuantum = errors.New("remote: the connection did not use the X25519MLKEM768 key exchange")
	// ErrPin means the server's certificate is not the pinned one.
	ErrPin = errors.New("remote: the server's certificate is not the pinned one")
)

// maxRecordsBody bounds what a server may send for a record listing.
const maxRecordsBody = 2 << 30

// Client talks to one vault on a server.
type Client struct {
	base  string
	token string
	http  *http.Client
}

var _ store.Store = (*Client)(nil)

// checkConnection is the rule every connection must meet, however it was
// set up: the pinned certificate, and the hybrid key exchange.
func checkConnection(cs tls.ConnectionState, pin [32]byte) error {
	if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].Raw) != pin {
		return ErrPin
	}
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("%w (it used %v)", ErrNotPostQuantum, cs.CurveID)
	}
	return nil
}

// TLSConfig is the client's TLS: version 1.3, the hybrid key exchange offered
// alone, the certificate pinned, and the result checked again once the
// handshake is done.
func TLSConfig(pin [32]byte) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		// The pin below is the trust decision: there is no CA to ask.
		InsecureSkipVerify: true,
		VerifyConnection:   func(cs tls.ConnectionState) error { return checkConnection(cs, pin) },
	}
}

// New makes a client for the vault at base, such as
// https://host:7900/v1/vaults/<id>, with a token and the server's pin.
func New(base, token string, pin [32]byte) (*Client, error) {
	if !strings.HasPrefix(base, "https://") {
		return nil, errors.New("remote: the address must start with https://")
	}
	return NewWithTLS(base, token, TLSConfig(pin)), nil
}

// NewWithTLS is New with a TLS configuration of the caller's own: for tests.
func NewWithTLS(base, token string, cfg *tls.Config) *Client {
	tr := &http.Transport{
		TLSClientConfig:       cfg,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
	}
	return &Client{base: strings.TrimSuffix(base, "/"), token: token, http: &http.Client{Transport: tr}}
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, size int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.ContentLength = size
		if size == 0 {
			req.Body = http.NoBody
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// apiError turns an error response into an error, and closes the body.
func apiError(resp *http.Response) error {
	defer resp.Body.Close()
	var msg struct {
		Error string `json:"error"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&msg)
	text := cleanText(msg.Error)
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusConflict:
		return store.ErrConflict
	case http.StatusNotFound:
		return store.ErrNotFound
	case http.StatusUnprocessableEntity, http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w: %s", store.ErrRefused, text)
	}
	return fmt.Errorf("remote: the server answered %s: %s", resp.Status, text)
}

// cleanText drops control characters from text a server sent, so it cannot
// drive a terminal.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

func hexOf(h store.Hash) string { return hex.EncodeToString(h[:]) }

func (c *Client) PutObject(ctx context.Context, h store.Hash, size int64, r io.Reader) error {
	resp, err := c.do(ctx, http.MethodPut, "/objects/"+hexOf(h), r, size)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil
	}
	if resp.StatusCode == http.StatusUnprocessableEntity {
		apiError(resp)
		return store.ErrHash
	}
	return apiError(resp)
}

func (c *Client) HasObject(ctx context.Context, h store.Hash) (int64, bool, error) {
	resp, err := c.do(ctx, http.MethodHead, "/objects/"+hexOf(h), nil, 0)
	if err != nil {
		return 0, false, err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.ContentLength, true, nil
	case http.StatusNotFound:
		return 0, false, nil
	case http.StatusUnauthorized:
		return 0, false, ErrUnauthorized
	}
	return 0, false, fmt.Errorf("remote: the server answered %s", resp.Status)
}

func (c *Client) GetObject(ctx context.Context, h store.Hash) (io.ReadCloser, int64, error) {
	resp, err := c.do(ctx, http.MethodGet, "/objects/"+hexOf(h), nil, 0)
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, apiError(resp)
	}
	if resp.ContentLength < 0 {
		resp.Body.Close()
		return nil, 0, errors.New("remote: the server did not say how long the object is")
	}
	return resp.Body, resp.ContentLength, nil
}

func (c *Client) Append(ctx context.Context, record []byte) error {
	resp, err := c.do(ctx, http.MethodPost, "/records", bytes.NewReader(record), int64(len(record)))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusCreated {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil
	}
	return apiError(resp)
}

func (c *Client) Records(ctx context.Context, from uint64) ([][]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, "/records?from="+strconv.FormatUint(from, 10), nil, 0)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, apiError(resp)
	}
	defer resp.Body.Close()
	return parseRecords(io.LimitReader(resp.Body, maxRecordsBody))
}

// parseRecords reads records framed as a 4-byte length and the record.
func parseRecords(body io.Reader) ([][]byte, error) {
	var out [][]byte
	var n [4]byte
	for {
		if _, err := io.ReadFull(body, n[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, fmt.Errorf("remote: the record list is cut off: %w", err)
		}
		size := binary.BigEndian.Uint32(n[:])
		if size > chain.MaxRecord {
			return nil, errors.New("remote: the server sent a record that is too long")
		}
		rec := make([]byte, size)
		if _, err := io.ReadFull(body, rec); err != nil {
			return nil, fmt.Errorf("remote: the record list is cut off: %w", err)
		}
		out = append(out, rec)
	}
}

func (c *Client) Head(ctx context.Context) (uint64, [32]byte, error) {
	var zero [32]byte
	resp, err := c.do(ctx, http.MethodGet, "/head", nil, 0)
	if err != nil {
		return 0, zero, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, zero, apiError(resp)
	}
	defer resp.Body.Close()
	var h struct {
		Seq  uint64 `json:"seq"`
		Hash string `json:"hash"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&h); err != nil {
		return 0, zero, err
	}
	b, err := hex.DecodeString(h.Hash)
	if err != nil || len(b) != 32 {
		return 0, zero, errors.New("remote: the server sent a head that is not valid")
	}
	return h.Seq, [32]byte(b), nil
}
