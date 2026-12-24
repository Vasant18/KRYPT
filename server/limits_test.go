package server

import (
	"bytes"
	"crypto/sha256"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
)

func plainServer(t *testing.T, cfg Config) (*httptest.Server, chain.VaultID, Tokens) {
	t.Helper()
	e := fixture.New(t)
	tok := Tokens{Reader: "reader-token-0123456789", Writer: "writer-token-0123456789"}
	cfg.Dir = t.TempDir()
	cfg.Vaults = map[chain.VaultID]Tokens{e.Vault: tok}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, e.Vault, tok
}

// A client that starts an upload and stops sending is dropped, not waited for.
func TestAStalledUploadIsDropped(t *testing.T) {
	old := progressTimeout
	progressTimeout = 300 * time.Millisecond
	defer func() { progressTimeout = old }()
	ts, id, tok := plainServer(t, Config{})
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	h := sha256.Sum256([]byte("x"))
	req := "PUT /v1/vaults/" + id.String() + "/objects/" + strings.Repeat("ab", 32) + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + tok.Writer + "\r\nContent-Length: 100\r\n\r\n0123456789"
	_ = h
	conn.Write([]byte(req))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	start := time.Now()
	n, _ := conn.Read(buf)
	if time.Since(start) > 3*time.Second {
		t.Fatal("a stalled upload was waited on")
	}
	if !bytes.Contains(buf[:n], []byte("4")) { // some 4xx/5xx answer or a closed connection
		t.Logf("answer: %q", buf[:n])
	}
}

// Past the limit, requests are turned away rather than queued without end.
func TestTooManyRequestsAtOnceGetA503(t *testing.T) {
	ts, id, tok := plainServer(t, Config{MaxInFlight: 1})
	pr := newPipe()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest("PUT", ts.URL+"/v1/vaults/"+id.String()+"/objects/"+strings.Repeat("cd", 32), pr)
		req.ContentLength = 100
		req.Header.Set("Authorization", "Bearer "+tok.Writer)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	// Let the stalled upload take the only slot before anything else asks.
	time.Sleep(300 * time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	var code int
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest("GET", ts.URL+"/v1/vaults/"+id.String()+"/head", nil)
		req.Header.Set("Authorization", "Bearer "+tok.Reader)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		code = resp.StatusCode
		if code == http.StatusServiceUnavailable {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	pr.close()
	wg.Wait()
	if code != http.StatusServiceUnavailable {
		t.Fatalf("the second request got %d, want 503", code)
	}
}

type pipe struct{ ch chan struct{} }

func newPipe() *pipe { return &pipe{ch: make(chan struct{})} }

func (p *pipe) Read([]byte) (int, error) { <-p.ch; return 0, http.ErrBodyReadAfterClose }
func (p *pipe) close()                   { close(p.ch) }
