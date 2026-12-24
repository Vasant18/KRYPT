package server

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
)

var testTokens = Tokens{Reader: "reader-token-0123456789", Writer: "writer-token-0123456789"}

func tokensFor(i int) Tokens {
	n := string(rune('a' + i))
	return Tokens{Reader: "reader-token-" + strings.Repeat(n, 10), Writer: "writer-token-" + strings.Repeat(n, 10)}
}

// plain starts a server over plain HTTP (these tests are about pacing, not TLS)
// holding n vaults, each provisioned with its own root.
func plain(t *testing.T, cfg Config, n int) (*httptest.Server, []chain.VaultID, []Tokens) {
	t.Helper()
	cfg.Dir = t.TempDir()
	cfg.Vaults = map[chain.VaultID]VaultConfig{}
	var ids []chain.VaultID
	var toks []Tokens
	for i := range n {
		e := fixture.New(t)
		cfg.Vaults[e.Vault] = VaultConfig{Tokens: tokensFor(i), Root: e.Root.Public()}
		ids = append(ids, e.Vault)
		toks = append(toks, tokensFor(i))
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	// Small send buffers, so a client that does not read pushes back on the
	// server at once instead of being absorbed by the kernel.
	ts.Config.ConnState = func(c net.Conn, st http.ConnState) {
		if tc, ok := c.(*net.TCPConn); ok && st == http.StateNew {
			tc.SetWriteBuffer(8 << 10)
		}
	}
	ts.Start()
	t.Cleanup(ts.Close)
	return ts, ids, toks
}

func objPath(id chain.VaultID, name string) string {
	return "/v1/vaults/" + id.String() + "/objects/" + name
}

func put(t *testing.T, ts *httptest.Server, id chain.VaultID, tok string, data []byte) string {
	t.Helper()
	name := hexOf(sha256Of(data))
	req, _ := http.NewRequest("PUT", ts.URL+objPath(id, name), bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode >= 300 {
		t.Fatalf("put: %v %v", resp, err)
	}
	resp.Body.Close()
	return name
}

func status(t *testing.T, ts *httptest.Server, method, path, tok string) int {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// stallUpload opens an upload that says it has 100 bytes and sends 10, and
// returns the connection so the test can watch what the server does with it.
func stallUpload(t *testing.T, ts *httptest.Server, id chain.VaultID, tok string, name string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.Write([]byte("PUT " + objPath(id, name) + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + tok + "\r\nContent-Length: 100\r\n\r\n0123456789"))
	return conn
}

// closedWithin reports whether the server closes the connection (or answers
// and closes) within d.
func closedWithin(conn net.Conn, d time.Duration) bool {
	conn.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, conn)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return true
}

// A client that starts an upload and stops sending is dropped, not waited for.
func TestAStalledUploadIsDropped(t *testing.T) {
	ts, ids, toks := plain(t, Config{Window: 300 * time.Millisecond}, 1)
	conn := stallUpload(t, ts, ids[0], toks[0].Writer, strings.Repeat("ab", 32))
	if !closedWithin(conn, 3*time.Second) {
		t.Fatal("a stalled upload was waited on")
	}
}

// One that sends a byte now and then is as bad as one that sends nothing: it
// is never silent for a whole window, but it is far below the rate.
func TestATrickledUploadIsDropped(t *testing.T) {
	ts, ids, toks := plain(t, Config{Window: 400 * time.Millisecond, MinRate: 4096}, 1)
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A million bytes promised, so the upload cannot simply finish.
	conn.Write([]byte("PUT " + objPath(ids[0], strings.Repeat("ef", 32)) + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + toks[0].Writer + "\r\nContent-Length: 1048576\r\n\r\n"))
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				if _, err := conn.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	}()
	if !closedWithin(conn, 3*time.Second) {
		t.Fatal("an upload at 20 bytes a second was never cut off")
	}
}

// slowRecorder is a response whose client takes each write slowly.
type slowRecorder struct {
	*httptest.ResponseRecorder
	delay time.Duration
}

func (s slowRecorder) Write(b []byte) (int, error) {
	time.Sleep(s.delay)
	return s.ResponseRecorder.Write(b)
}

// A response written at a trickle, though no single write stalls, is cut off
// at the end of a window: the pace is checked, not only that something moves.
func TestARateWriterCutsOffATrickle(t *testing.T) {
	cfg := Config{Window: 200 * time.Millisecond, MinRate: 10000}
	w := newRateWriter(slowRecorder{httptest.NewRecorder(), 40 * time.Millisecond}, cfg)
	start := time.Now()
	var err error
	for err == nil && time.Since(start) < 3*time.Second {
		_, err = w.Write(make([]byte, 100)) // 2.5 KB/s against 10 KB/s
	}
	if err != errTooSlow {
		t.Fatalf("got %v after %v, want errTooSlow", err, time.Since(start))
	}
	if time.Since(start) > time.Second {
		t.Fatalf("cut off after %v, not about one window", time.Since(start))
	}
	// A fast writer is left alone.
	fast := newRateWriter(httptest.NewRecorder(), cfg)
	for range 200 {
		if _, err := fast.Write(make([]byte, 4096)); err != nil {
			t.Fatalf("a fast writer: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
}

type slowReader struct{ delay time.Duration }

func (s slowReader) Read(b []byte) (int, error) {
	time.Sleep(s.delay)
	return copy(b, "x"), nil
}

func TestAProgressBodyCutsOffATrickle(t *testing.T) {
	cfg := Config{Window: 200 * time.Millisecond, MinRate: 10000}
	m := newMeter(cfg)
	body := &progressBody{r: slowReader{30 * time.Millisecond}, rc: http.NewResponseController(httptest.NewRecorder()), m: m}
	start := time.Now()
	var err error
	buf := make([]byte, 64)
	for err == nil && time.Since(start) < 3*time.Second {
		_, err = body.Read(buf)
	}
	if err != errTooSlow || time.Since(start) > time.Second {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
}

// A client that does not read its response cannot hold a slot for ever.
func TestASlowReaderIsCutOffAndOnlyHoldsItsOwnVaultsShare(t *testing.T) {
	ts, ids, toks := plain(t, Config{MaxPerVault: 1, MaxInFlight: 4, Window: 500 * time.Millisecond}, 2)
	big := bytes.Repeat([]byte("z"), 24<<20)
	name := put(t, ts, ids[0], toks[0].Writer, big)

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.(*net.TCPConn).SetReadBuffer(1)
	conn.Write([]byte("GET " + objPath(ids[0], name) + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + toks[0].Reader + "\r\n\r\n"))
	time.Sleep(250 * time.Millisecond) // the server is now writing into a buffer that does not drain

	if got := status(t, ts, "GET", "/v1/vaults/"+ids[0].String()+"/head", toks[0].Reader); got != http.StatusServiceUnavailable {
		t.Errorf("the same vault, while its only slot is held: %d, want 503", got)
	}
	if got := status(t, ts, "GET", "/v1/vaults/"+ids[1].String()+"/head", toks[1].Reader); got != http.StatusOK {
		t.Errorf("another vault was stopped by the slow reader: %d", got)
	}
	// Within a few windows the slow reader is cut off and the slot is free.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if status(t, ts, "GET", "/v1/vaults/"+ids[0].String()+"/head", toks[0].Reader) == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow reader still holds the slot after 5 s")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// All vaults together are bounded too, by a number smaller than the sum.
func TestTheGlobalBudgetIsSmallerThanTheSumOfTheShares(t *testing.T) {
	ts, ids, toks := plain(t, Config{MaxPerVault: 1, MaxInFlight: 2, Window: 20 * time.Second}, 3)
	stallUpload(t, ts, ids[0], toks[0].Writer, strings.Repeat("01", 32))
	stallUpload(t, ts, ids[1], toks[1].Writer, strings.Repeat("23", 32))
	time.Sleep(300 * time.Millisecond)
	if got := status(t, ts, "GET", "/v1/vaults/"+ids[2].String()+"/head", toks[2].Reader); got != http.StatusServiceUnavailable {
		t.Fatalf("a third vault with the whole budget held: %d, want 503", got)
	}
	if got := status(t, ts, "GET", "/v1/vaults/"+ids[0].String()+"/head", toks[0].Reader); got != http.StatusServiceUnavailable {
		t.Fatalf("the first vault's second request: %d, want 503", got)
	}
}

func TestADefaultShareIsSmallerThanTheBudget(t *testing.T) {
	var c Config
	c.defaults()
	if c.MaxPerVault >= c.MaxInFlight || c.MaxPerVault <= 0 {
		t.Fatalf("per-vault %d, global %d", c.MaxPerVault, c.MaxInFlight)
	}
	if c.Window <= 0 || c.MinRate <= 0 || c.ReadHeaderTimeout <= 0 || c.IdleTimeout <= 0 || c.MaxHeaderBytes <= 0 || c.MaxObject <= 0 {
		t.Fatalf("a limit is unset: %+v", c)
	}
}

func TestTheMeter(t *testing.T) {
	m := &meter{window: 100 * time.Millisecond, min: 1000, start: time.Now()}
	if err := m.account(10); err != nil {
		t.Fatalf("inside the window: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if err := m.account(0); err != errTooSlow {
		t.Fatalf("a window with 10 bytes at 1000 B/s: %v", err)
	}
	m = &meter{window: 100 * time.Millisecond, min: 1000, start: time.Now()}
	time.Sleep(120 * time.Millisecond)
	if err := m.account(500); err != nil {
		t.Fatalf("a window with enough: %v", err)
	}
	if m.n != 0 {
		t.Fatal("the window did not start over")
	}
}

func TestTheHTTPServerLimits(t *testing.T) {
	e := fixture.New(t)
	srv, err := New(Config{Dir: t.TempDir(), Vaults: map[chain.VaultID]VaultConfig{e.Vault: {Tokens: testTokens, Root: e.Root.Public()}},
		ReadHeaderTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	hs := srv.HTTPServer(nil)
	if hs.ReadHeaderTimeout != 300*time.Millisecond || hs.IdleTimeout <= 0 || hs.MaxHeaderBytes != defaultHeaderMax {
		t.Fatalf("limits: %v %v %d", hs.ReadHeaderTimeout, hs.IdleTimeout, hs.MaxHeaderBytes)
	}
	ts := httptest.NewUnstartedServer(hs.Handler)
	ts.Config.ReadHeaderTimeout, ts.Config.MaxHeaderBytes = hs.ReadHeaderTimeout, hs.MaxHeaderBytes
	ts.Start()
	defer ts.Close()

	// Headers that are too big.
	req, _ := http.NewRequest("GET", ts.URL+"/healthz", nil)
	req.Header.Set("X-Big", strings.Repeat("a", 64<<10))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("64 KiB of header: %d", resp.StatusCode)
	}
	// Headers that never finish.
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("GET /healthz HTTP/1.1\r\nHost: x\r\nX-Slow: "))
	if !closedWithin(conn, 3*time.Second) {
		t.Error("a client that never finishes its headers is waited on")
	}
}

func TestTheObjectCapIsConfigurable(t *testing.T) {
	ts, ids, toks := plain(t, Config{MaxObject: 10}, 1)
	big := []byte("eleven byte")
	req, _ := http.NewRequest("PUT", ts.URL+objPath(ids[0], hexOf(sha256Of(big))), bytes.NewReader(big))
	req.Header.Set("Authorization", "Bearer "+toks[0].Writer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusLengthRequired {
		t.Fatalf("an object over the cap: %v %v", resp, err)
	}
	put(t, ts, ids[0], toks[0].Writer, []byte("ten bytes!"))
}
