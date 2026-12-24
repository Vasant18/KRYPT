package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/store"
)

var ctx = context.Background()

func TestCheckConnection(t *testing.T) {
	raw := []byte("a certificate")
	pin := sha256.Sum256(raw)
	good := tls.ConnectionState{
		Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768,
		PeerCertificates: []*x509.Certificate{{Raw: raw}},
	}
	if err := checkConnection(good, pin); err != nil {
		t.Fatalf("a good connection: %v", err)
	}
	with := func(f func(*tls.ConnectionState)) tls.ConnectionState {
		cs := good
		f(&cs)
		return cs
	}
	cases := []struct {
		name string
		cs   tls.ConnectionState
		want error
	}{
		{"another certificate", with(func(cs *tls.ConnectionState) { cs.PeerCertificates = []*x509.Certificate{{Raw: []byte("other")}} }), ErrPin},
		{"no certificate", with(func(cs *tls.ConnectionState) { cs.PeerCertificates = nil }), ErrPin},
		{"classical key exchange", with(func(cs *tls.ConnectionState) { cs.CurveID = tls.X25519 }), ErrNotPostQuantum},
		{"a curve of the NIST kind", with(func(cs *tls.ConnectionState) { cs.CurveID = tls.CurveP256 }), ErrNotPostQuantum},
		{"another hybrid", with(func(cs *tls.ConnectionState) { cs.CurveID = tls.SecP256r1MLKEM768 }), ErrNotPostQuantum},
		{"TLS 1.2", with(func(cs *tls.ConnectionState) { cs.Version = tls.VersionTLS12 }), ErrNotPostQuantum},
	}
	for _, c := range cases {
		if err := checkConnection(c.cs, pin); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestClientTLSConfig(t *testing.T) {
	cfg := TLSConfig([32]byte{})
	if cfg.MinVersion != tls.VersionTLS13 || len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("the client offers %v at TLS %x", cfg.CurvePreferences, cfg.MinVersion)
	}
	if cfg.VerifyConnection == nil {
		t.Fatal("no connection check")
	}
}

func TestCleanText(t *testing.T) {
	if got := cleanText("ok \x1b[2J done\n\x00"); got != "ok [2J done" {
		t.Fatalf("%q", got)
	}
}

// hostile starts a pinned TLS server whose handler the test chooses.
func hostile(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	c, err := New(ts.URL, "tok", sha256.Sum256(ts.Certificate().Raw))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func frame(recs ...[]byte) []byte {
	var out []byte
	for _, r := range recs {
		out = binary.BigEndian.AppendUint32(out, uint32(len(r)))
		out = append(out, r...)
	}
	return out
}

func TestRecordsParsing(t *testing.T) {
	good := frame([]byte("one"), []byte("two"))
	cases := []struct {
		name string
		body []byte
		ok   bool
		n    int
	}{
		{"two records", good, true, 2},
		{"none", nil, true, 0},
		{"a record cut short", good[:len(good)-1], false, 0},
		{"a length cut short", append(bytes.Clone(good), 0, 0), false, 0},
		{"a record that is too long", binary.BigEndian.AppendUint32(nil, chain.MaxRecord+1), false, 0},
		{"a huge length with nothing after it", binary.BigEndian.AppendUint32(nil, 1<<31), false, 0},
	}
	for _, c := range cases {
		cl := hostile(t, func(w http.ResponseWriter, r *http.Request) { w.Write(c.body) })
		recs, err := cl.Records(ctx, 1)
		if (err == nil) != c.ok || len(recs) != c.n {
			t.Errorf("%s: %d records, err %v", c.name, len(recs), err)
		}
	}
}

func TestHeadParsing(t *testing.T) {
	cases := map[string]bool{
		`{"seq":3,"hash":"` + strings.Repeat("ab", 32) + `"}`: true,
		`{"seq":3,"hash":"zz"}`:                               false,
		`{"seq":3,"hash":"abcd"}`:                             false,
		`not json`:                                            false,
		``:                                                    false,
	}
	for body, ok := range cases {
		cl := hostile(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) })
		seq, h, err := cl.Head(ctx)
		if (err == nil) != ok {
			t.Errorf("%q: %d %x %v", body, seq, h, err)
		}
	}
}

func TestErrorMapping(t *testing.T) {
	cases := []struct {
		code int
		want error
	}{
		{401, ErrUnauthorized}, {409, store.ErrConflict}, {404, store.ErrNotFound},
		{422, store.ErrRefused}, {400, store.ErrRefused}, {413, store.ErrRefused},
	}
	for _, c := range cases {
		cl := hostile(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.code)
			w.Write([]byte(`{"error":"bad \u001b[31mthing\u001b[0m"}`))
		})
		err := cl.Append(ctx, []byte("x"))
		if !errors.Is(err, c.want) {
			t.Errorf("%d: got %v, want %v", c.code, err, c.want)
		}
		if err != nil && strings.ContainsRune(err.Error(), 0x1b) {
			t.Errorf("%d: the server's escape characters reach the message: %q", c.code, err)
		}
	}
	cl := hostile(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	if err := cl.Append(ctx, []byte("x")); err == nil || errors.Is(err, store.ErrConflict) {
		t.Errorf("a 500: %v", err)
	}
}

func TestObjectCalls(t *testing.T) {
	data := []byte("ciphertext")
	h := store.Hash(sha256.Sum256(data))
	var gotPath, gotAuth, gotMethod string
	var gotBody []byte
	cl := hostile(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth, gotMethod = r.URL.Path, r.Header.Get("Authorization"), r.Method
		gotBody, _ = io.ReadAll(r.Body)
		switch r.Method {
		case http.MethodPut:
			w.WriteHeader(http.StatusCreated)
		case http.MethodHead:
			w.Header().Set("Content-Length", "10")
		case http.MethodGet:
			w.Write(data)
		}
	})
	if err := cl.PutObject(ctx, h, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if gotMethod != "PUT" || !bytes.Equal(gotBody, data) || gotAuth != "Bearer tok" || !strings.HasSuffix(gotPath, "/objects/"+hexOf(h)) {
		t.Errorf("put: %s %s %q %q", gotMethod, gotPath, gotAuth, gotBody)
	}
	if n, ok, err := cl.HasObject(ctx, h); err != nil || !ok || n != 10 {
		t.Errorf("has: %d %v %v", n, ok, err)
	}
	rc, n, err := cl.GetObject(ctx, h)
	if err != nil || n != int64(len(data)) {
		t.Fatalf("get: %d %v", n, err)
	}
	rc.Close()
	// An empty object is sent with a length of zero and no body.
	if err := cl.PutObject(ctx, store.Hash(sha256.Sum256(nil)), 0, bytes.NewReader(nil)); err != nil {
		t.Errorf("an empty object: %v", err)
	}
}

func TestAServerThatDoesNotSayHowLongAnObjectIsIsRefused(t *testing.T) {
	cl := hostile(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Transfer-Encoding", "chunked")
		w.Write([]byte("abc"))
		w.(http.Flusher).Flush()
		w.Write([]byte("def"))
	})
	if _, _, err := cl.GetObject(ctx, store.Hash{1}); err == nil {
		t.Fatal("an object of unknown length is accepted")
	}
}

func TestOnlyHTTPSAddresses(t *testing.T) {
	for _, a := range []string{"http://x", "ftp://x", "x", ""} {
		if _, err := New(a, "t", [32]byte{}); err == nil {
			t.Errorf("%q is accepted", a)
		}
	}
}

func FuzzParseRecords(f *testing.F) {
	f.Add(frame([]byte("one"), []byte("two")))
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 5, 1, 2})
	f.Fuzz(func(t *testing.T, in []byte) {
		recs, err := parseRecords(bytes.NewReader(in))
		if err != nil {
			return
		}
		if !bytes.Equal(frame(recs...), in) {
			t.Fatal("records that parse do not frame back to their input")
		}
	})
}
