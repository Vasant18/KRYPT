package server_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/server"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/store/remote"
)

func benchServer(b *testing.B, curves []tls.CurveID) (*httptest.Server, [32]byte) {
	b.Helper()
	dir := b.TempDir()
	if _, err := server.NewCertificate(dir+"/c.crt", dir+"/c.key", []string{"127.0.0.1"}, 3600e9); err != nil {
		b.Fatal(err)
	}
	c, leaf, err := server.LoadCertificate(dir+"/c.crt", dir+"/c.key")
	if err != nil {
		b.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13, CurvePreferences: curves}
	ts.StartTLS()
	b.Cleanup(ts.Close)
	return ts, server.Pin(leaf)
}

// A TLS 1.3 handshake with the hybrid key exchange, against the classical one.
func BenchmarkHandshake(b *testing.B) {
	for name, curves := range map[string][]tls.CurveID{
		"X25519MLKEM768 (hybrid)": {tls.X25519MLKEM768},
		"X25519 (classical)":      {tls.X25519},
	} {
		b.Run(name, func(b *testing.B) {
			ts, _ := benchServer(b, curves)
			cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: curves}
			for b.Loop() {
				conn, err := net.Dial("tcp", ts.Listener.Addr().String())
				if err != nil {
					b.Fatal(err)
				}
				tc := tls.Client(conn, cfg)
				if err := tc.Handshake(); err != nil {
					b.Fatal(err)
				}
				tc.Close()
			}
		})
	}
}

// Objects through the whole stack: pinned TLS, the HTTP API, the directory store.
func BenchmarkTransfer(b *testing.B) {
	e, rg := benchRig(b)
	data := make([]byte, 16<<20)
	h := store.Hash(sha256.Sum256(data))
	c, err := remote.New(rg.base, e.writer, rg.pin)
	if err != nil {
		b.Fatal(err)
	}
	rd, _ := remote.New(rg.base, e.reader, rg.pin)
	b.Run("put 16 MiB", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			// A fresh object each time, so the server stores it: change a byte.
			data[0]++
			hh := store.Hash(sha256.Sum256(data))
			if err := c.PutObject(ctx, hh, int64(len(data)), bytes.NewReader(data)); err != nil {
				b.Fatal(err)
			}
			h = hh
		}
	})
	b.Run("get 16 MiB", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			rc, _, err := rd.GetObject(ctx, h)
			if err != nil {
				b.Fatal(err)
			}
			io.Copy(io.Discard, rc)
			rc.Close()
		}
	})
}

type benchTokens struct{ reader, writer string }
type benchBase struct {
	base string
	pin  [32]byte
}

// benchRig starts a server with one vault, over pinned post-quantum TLS.
func benchRig(b *testing.B) (benchTokens, benchBase) {
	b.Helper()
	e := fixture.New(b)
	dir := b.TempDir()
	tok := server.Tokens{Reader: "reader-token-0123456789", Writer: "writer-token-0123456789"}
	srv, err := server.New(server.Config{Dir: dir + "/data", Vaults: map[chain.VaultID]server.VaultConfig{e.Vault: {Tokens: tok, Root: e.Root.Public()}}})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := server.NewCertificate(dir+"/c.crt", dir+"/c.key", []string{"127.0.0.1"}, 3600e9); err != nil {
		b.Fatal(err)
	}
	c, leaf, err := server.LoadCertificate(dir+"/c.crt", dir+"/c.key")
	if err != nil {
		b.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = server.TLSConfig(c)
	ts.StartTLS()
	b.Cleanup(ts.Close)
	return benchTokens{tok.Reader, tok.Writer}, benchBase{ts.URL + "/v1/vaults/" + e.Vault.String(), server.Pin(leaf)}
}
