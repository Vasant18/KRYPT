package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/server"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/store/remote"
	"github.com/Vasant18/krypt/vault"
)

var ctx = context.Background()

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type rig struct {
	t   *testing.T
	env *fixture.Env
	clk *clock
	srv *server.Server
	ts  *httptest.Server
	pin [32]byte
	tok server.Tokens
	dir string
	cfg server.Config
}

func newRig(t *testing.T) *rig {
	t.Helper()
	e := fixture.New(t)
	r := &rig{t: t, env: e, clk: &clock{t: fixture.Start}, dir: t.TempDir(),
		tok: server.Tokens{Reader: "reader-token-0123456789", Writer: "writer-token-0123456789"}}
	r.cfg = server.Config{Dir: filepath.Join(r.dir, "data"), Vaults: map[chain.VaultID]server.VaultConfig{e.Vault: {Tokens: r.tok, Root: e.Root.Public()}}, Now: r.clk.Now}
	srv, err := server.New(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.srv = srv
	certPath, keyPath := filepath.Join(r.dir, "s.crt"), filepath.Join(r.dir, "s.key")
	if _, err := server.NewCertificate(certPath, keyPath, []string{"127.0.0.1"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	c, leaf, err := server.LoadCertificate(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	r.ts = httptest.NewUnstartedServer(srv.Handler())
	r.ts.TLS = server.TLSConfig(c)
	r.ts.StartTLS()
	t.Cleanup(r.ts.Close)
	r.pin = server.Pin(leaf)
	return r
}

func (r *rig) base() string { return r.ts.URL + "/v1/vaults/" + r.env.Vault.String() }

func (r *rig) client(token string) *remote.Client {
	r.t.Helper()
	c, err := remote.New(r.base(), token, r.pin)
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) vault(token string) *vault.Vault {
	return r.vaultWith(token, r.clk.Now)
}

func (r *rig) vaultWith(token string, now func() time.Time) *vault.Vault {
	return &vault.Vault{Store: r.client(token), Root: r.env.Root.Public(), ID: r.env.Vault, Now: now}
}

func (r *rig) init() {
	r.t.Helper()
	e := r.env
	if _, err := r.vault(r.tok.Writer).Init(ctx, vault.InitOptions{Name: "remote", Policy: e.Policy, Signer: e.Signer, SignerCert: e.SignerCert, Recipients: e.RecipCerts, Vault: e.Vault}); err != nil {
		r.t.Fatal(err)
	}
}

// vaultReader is a client that reads with the reader token and writes with the
// writer's: the CLI does the same with one token at a time.
func (r *rig) signer() vault.Signer { return vault.Signer{Cert: r.env.SignerCert, Key: r.env.Signer} }

func sampleDir(t *testing.T, dir string) string {
	t.Helper()
	src := filepath.Join(dir, "src")
	for p, data := range map[string]string{"a.txt": "alpha", "sub/b.bin": strings.Repeat("b", 150000), "sub/deeper/c": "c"} {
		full := filepath.Join(src, p)
		os.MkdirAll(filepath.Dir(full), 0o700)
		if err := os.WriteFile(full, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return src
}

// raw makes a request with a chosen token and body, over the pinned TLS.
func (r *rig) raw(method, path, token string, body io.Reader, length int64) (*http.Response, error) {
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: remote.TLSConfig(r.pin)}}
	req, err := http.NewRequest(method, r.base()+path, body)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil && length >= 0 {
		req.ContentLength = length
	}
	return hc.Do(req)
}

func TestTheWholeFlowOverTLS(t *testing.T) {
	r := newRig(t)
	r.init()
	src := sampleDir(t, r.dir)
	w := r.vault(r.tok.Writer)
	r.clk.Add(time.Minute)
	res, err := w.Backup(ctx, src, vault.BackupOptions{Signer: r.env.Signer, SignerCert: r.env.SignerCert, Name: "over tls"})
	if err != nil {
		t.Fatal(err)
	}
	// Restoring takes the reader's token only.
	rd := r.vault(r.tok.Reader)
	to := filepath.Join(r.dir, "out")
	if _, err := rd.Restore(ctx, res.ID, vault.RestoreOptions{Key: r.env.Recips[0], Target: to}); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"a.txt": "alpha", "sub/deeper/c": "c"} {
		if got, _ := os.ReadFile(filepath.Join(to, p)); string(got) != want {
			t.Errorf("%s: %q", p, got)
		}
	}
	// Rotation and deletion go through the same API.
	_, c2 := r.env.NewRecipient("second ops")
	r.clk.Add(time.Minute)
	if n, err := w.RotateRecipient(ctx, vault.RotateRecipientOptions{Old: r.env.Recips[0], New: c2, Signer: r.signer()}); err != nil || n != 1 {
		t.Fatalf("rotate: %d %v", n, err)
	}
	r.clk.Add(time.Minute)
	st, _ := rd.Open(ctx)
	objs := st.Backups[res.ID].Manifest.Objects
	if _, err := w.Delete(ctx, []chain.BackupID{res.ID}, r.signer()); err != nil {
		t.Fatal(err)
	}
	// The server freed the objects on its own.
	c := r.client(r.tok.Writer)
	for _, o := range objs {
		if _, ok, err := c.HasObject(ctx, store.Hash(o.Hash)); err != nil || ok {
			t.Fatalf("object %x after the delete: %v %v", o.Hash[:4], ok, err)
		}
	}
}

func TestTheConnectionIsPostQuantum(t *testing.T) {
	r := newRig(t)
	conn, err := tls.Dial("tcp", r.ts.Listener.Addr().String(), remote.TLSConfig(r.pin))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("version %x, group %v", cs.Version, cs.CurveID)
	}
}

func TestAClassicalOnlyServerIsRefused(t *testing.T) {
	r := newRig(t)
	hits := 0
	cl := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	c, leaf, err := server.LoadCertificate(filepath.Join(r.dir, "s.crt"), filepath.Join(r.dir, "s.key"))
	if err != nil {
		t.Fatal(err)
	}
	cl.TLS = &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	cl.StartTLS()
	defer cl.Close()
	client, _ := remote.New(cl.URL+"/v1/vaults/"+r.env.Vault.String(), r.tok.Reader, server.Pin(leaf))
	if _, _, err := client.Head(ctx); err == nil {
		t.Fatal("a client talks to a server that does only classical key exchange")
	}
	if hits != 0 {
		t.Fatal("a request reached a classical-only server")
	}
}

func TestAWrongPinIsRefused(t *testing.T) {
	r := newRig(t)
	other := r.pin
	other[0] ^= 1
	c, _ := remote.New(r.base(), r.tok.Reader, other)
	if _, _, err := c.Head(ctx); !errors.Is(err, remote.ErrPin) {
		t.Fatalf("got %v, want ErrPin", err)
	}
	if _, err := remote.New("http://example.com/x", "t", r.pin); err == nil {
		t.Error("a plain http address is accepted")
	}
}

func TestRolesAndTokens(t *testing.T) {
	r := newRig(t)
	r.init()
	data := []byte("ciphertext-ish")
	h := store.Hash(sha(data))
	w, rd := r.client(r.tok.Writer), r.client(r.tok.Reader)
	if err := rd.PutObject(ctx, h, int64(len(data)), bytes.NewReader(data)); !errors.Is(err, remote.ErrUnauthorized) {
		t.Errorf("a reader puts an object: %v", err)
	}
	if err := w.PutObject(ctx, h, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.GetObject(ctx, h); !errors.Is(err, remote.ErrUnauthorized) {
		t.Errorf("a writer reads an object: %v", err)
	}
	// A writer reads the chain it appends to, but no stored object.
	if _, _, err := w.Head(ctx); err != nil {
		t.Errorf("a writer reads the head: %v", err)
	}
	if _, err := w.Records(ctx, 1); err != nil {
		t.Errorf("a writer lists records: %v", err)
	}
	for name, c := range map[string]*remote.Client{"writer": w, "reader": rd} {
		if size, ok, err := c.HasObject(ctx, h); err != nil || !ok || size != int64(len(data)) {
			t.Errorf("%s: has: %d %v %v", name, size, ok, err)
		}
	}
	rc, _, err := rd.GetObject(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, data) {
		t.Error("an object does not read back")
	}
	if err := rd.Append(ctx, []byte("x")); !errors.Is(err, remote.ErrUnauthorized) {
		t.Errorf("a reader appends: %v", err)
	}
	for _, tok := range []string{"", "wrong-token-0123456789", r.tok.Reader + "x", r.tok.Writer + "x"} {
		if _, _, err := r.client(tok).Head(ctx); !errors.Is(err, remote.ErrUnauthorized) {
			t.Errorf("token %q: %v", tok, err)
		}
	}
	// An unknown vault looks like a wrong token.
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: remote.TLSConfig(r.pin)}}
	req, _ := http.NewRequest("GET", r.ts.URL+"/v1/vaults/"+strings.Repeat("0", 32)+"/head", nil)
	req.Header.Set("Authorization", "Bearer "+r.tok.Reader)
	if resp, err := hc.Do(req); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unknown vault: %v %v", resp, err)
	}
}

func TestConfigRefusals(t *testing.T) {
	e := fixture.New(t)
	f2 := fixture.New(t)
	mk := func(v map[chain.VaultID]server.VaultConfig) error {
		_, err := server.New(server.Config{Dir: t.TempDir(), Vaults: v})
		return err
	}
	good := func(e *fixture.Env, r, w string) server.VaultConfig {
		return server.VaultConfig{Tokens: server.Tokens{Reader: r, Writer: w}, Root: e.Root.Public()}
	}
	if err := mk(map[chain.VaultID]server.VaultConfig{e.Vault: good(e, "short", "writer-token-0123456789")}); err == nil {
		t.Error("a short token is accepted")
	}
	if err := mk(map[chain.VaultID]server.VaultConfig{e.Vault: good(e, "same-token-0123456789", "same-token-0123456789")}); err == nil {
		t.Error("one token for both roles is accepted")
	}
	if err := mk(map[chain.VaultID]server.VaultConfig{
		e.Vault:  good(e, "reader-one-0123456789", "writer-one-0123456789"),
		f2.Vault: good(f2, "reader-one-0123456789", "writer-two-0123456789"),
	}); err == nil {
		t.Error("a token shared by two vaults is accepted")
	}
	if err := mk(map[chain.VaultID]server.VaultConfig{e.Vault: {Tokens: server.Tokens{Reader: "reader-one-0123456789", Writer: "writer-one-0123456789"}}}); err == nil {
		t.Error("a vault with no root is accepted")
	}
	if err := mk(map[chain.VaultID]server.VaultConfig{e.Vault: good(e, "reader-one-0123456789", "writer-one-0123456789")}); err != nil {
		t.Errorf("a good config: %v", err)
	}
}

// A vault belongs to the root the operator gave it: a genesis under another
// root, from a holder of the writer token, does not take the vault over.
func TestAGenesisUnderAnotherRootIsRefused(t *testing.T) {
	r := newRig(t)
	squatter := fixture.New(t)
	sv := &vault.Vault{Store: r.client(r.tok.Writer), Root: squatter.Root.Public(), ID: r.env.Vault, Now: r.clk.Now}
	_, err := sv.Init(ctx, vault.InitOptions{Name: "mine now", Policy: squatter.Policy, Signer: squatter.Signer, SignerCert: squatter.SignerCert,
		Recipients: squatter.RecipCerts, Vault: r.env.Vault})
	if !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), "root") {
		t.Fatalf("got %v", err)
	}
	if seq, _, _ := r.client(r.tok.Reader).Head(ctx); seq != 0 {
		t.Fatalf("the squatter's genesis is the vault's: head %d", seq)
	}
	// The operator's root is accepted.
	r.init()
	if seq, _, _ := r.client(r.tok.Reader).Head(ctx); seq != 1 {
		t.Fatalf("the right genesis: head %d", seq)
	}
	// And once it is there, nothing replaces it.
	_, err = sv.Init(ctx, vault.InitOptions{Name: "again", Policy: squatter.Policy, Signer: squatter.Signer, SignerCert: squatter.SignerCert,
		Recipients: squatter.RecipCerts, Vault: r.env.Vault})
	if err == nil {
		t.Fatal("a second genesis is accepted")
	}
}

// The root a vault was provisioned with is the root of its stored chain: a
// server restarted with another root will not serve it.
func TestAnExistingVaultsRootCannotBeReplaced(t *testing.T) {
	r := newRig(t)
	r.init()
	other := fixture.New(t)
	cfg := r.cfg
	cfg.Vaults = map[chain.VaultID]server.VaultConfig{r.env.Vault: {Tokens: r.tok, Root: other.Root.Public()}}
	if _, err := server.New(cfg); err == nil {
		t.Fatal("a server starts a vault under a root its chain does not have")
	}
}

func TestObjectRefusals(t *testing.T) {
	r := newRig(t)
	r.init()
	data := []byte("some object")
	h := store.Hash(sha(data))
	w := r.client(r.tok.Writer)
	if err := w.PutObject(ctx, store.Hash{9}, int64(len(data)), bytes.NewReader(data)); !errors.Is(err, store.ErrHash) {
		t.Errorf("bytes that do not match the name: %v", err)
	}
	if err := w.PutObject(ctx, h, int64(len(data))-1, bytes.NewReader(data)); err == nil {
		t.Error("an object longer than its declared length is stored")
	}
	if _, ok, _ := w.HasObject(ctx, h); ok {
		t.Error("a refused object is held")
	}
	// No length: chunked.
	resp, err := r.raw("PUT", "/objects/"+strings.Repeat("ab", 32), r.tok.Writer, io.NopCloser(bytes.NewReader(data)), -1)
	if err != nil || resp.StatusCode != http.StatusLengthRequired {
		t.Errorf("no content length: %v %v", resp, err)
	}
	resp, err = r.raw("PUT", "/objects/not-a-hash", r.tok.Writer, bytes.NewReader(data), int64(len(data)))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad name: %v %v", resp, err)
	}
	if err := w.PutObject(ctx, h, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if err := w.PutObject(ctx, h, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Errorf("putting an object twice: %v", err)
	}
	rd := r.client(r.tok.Reader)
	if _, _, err := rd.GetObject(ctx, store.Hash{1}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a missing object: %v", err)
	}
}

func TestRecordRefusals(t *testing.T) {
	r := newRig(t)
	r.init()
	e := r.env
	w := r.client(r.tok.Writer)
	seq, hash, _ := r.client(r.tok.Reader).Head(ctx)
	mk := func(seq uint64, prev [32]byte, vault chain.VaultID, kind chain.Kind, body []byte, at time.Time) []byte {
		rec, err := chain.New(vault, seq, chain.Hash(prev), at.Unix(), kind, body, e.SignerCert, e.Signer)
		if err != nil {
			t.Fatal(err)
		}
		return rec.Bytes()
	}
	now := r.clk.Now().Add(time.Minute)
	r.clk.Add(time.Minute)
	backup := func(objects int) []byte {
		m := e.Manifest("x", 0, e.RecipCerts, objects)
		return m.Encode()
	}
	other := fixture.New(t)
	cases := map[string]struct {
		rec  []byte
		want error
	}{
		"junk":                     {[]byte("not a record"), store.ErrRefused},
		"a gap":                    {mk(seq+2, hash, e.Vault, chain.Backup, backup(1), now), store.ErrConflict},
		"a wrong previous hash":    {mk(seq+1, [32]byte{1}, e.Vault, chain.Backup, backup(1), now), store.ErrConflict},
		"another vault":            {mk(seq+1, hash, other.Vault, chain.Backup, backup(1), now), store.ErrRefused},
		"objects it does not hold": {mk(seq+1, hash, e.Vault, chain.Backup, backup(2), now), store.ErrRefused},
		"a stranger's signature": func() struct {
			rec  []byte
			want error
		} {
			rec, _ := chain.New(e.Vault, seq+1, chain.Hash(hash), now.Unix(), chain.Backup, backup(1), other.SignerCert, other.Signer)
			return struct {
				rec  []byte
				want error
			}{rec.Bytes(), store.ErrRefused}
		}(),
		"a time far from the server's clock": {mk(seq+1, hash, e.Vault, chain.Backup, backup(1), now.Add(-time.Hour)), store.ErrRefused},
		"a second genesis":                   {mk(seq+1, hash, e.Vault, chain.Genesis, (&chain.GenesisBody{Name: "again", Root: e.Root.Public().Bytes(), Policy: e.Policy, Signer: e.SignerCert, Recipients: e.RecipCerts}).Encode(), now), store.ErrRefused},
	}
	for name, c := range cases {
		if err := w.Append(ctx, c.rec); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if s, _, _ := r.client(r.tok.Reader).Head(ctx); s != seq {
		t.Fatalf("a refused record moved the head to %d", s)
	}
	// An oversized body.
	resp, err := r.raw("POST", "/records", r.tok.Writer, io.LimitReader(zeros{}, chain.MaxRecord+1000), chain.MaxRecord+1000)
	if err == nil && resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("an oversized record: %v", resp.Status)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestABackupOfObjectsOfTheWrongSizeIsRefused(t *testing.T) {
	r := newRig(t)
	r.init()
	e := r.env
	w := r.client(r.tok.Writer)
	data := []byte("an object")
	h := sha(data)
	if err := w.PutObject(ctx, store.Hash(h), int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	seq, hash, _ := r.client(r.tok.Reader).Head(ctx)
	m := e.Manifest("x", 0, e.RecipCerts, 1)
	m.Objects[0] = chain.Object{Hash: h, Size: uint64(len(data)) + 5}
	r.clk.Add(time.Minute)
	rec, _ := chain.New(e.Vault, seq+1, chain.Hash(hash), r.clk.Now().Unix(), chain.Backup, m.Encode(), e.SignerCert, e.Signer)
	if err := w.Append(ctx, rec.Bytes()); !errors.Is(err, store.ErrRefused) {
		t.Fatalf("got %v", err)
	}
	m.Objects[0].Size = uint64(len(data))
	rec, _ = chain.New(e.Vault, seq+1, chain.Hash(hash), r.clk.Now().Unix(), chain.Backup, m.Encode(), e.SignerCert, e.Signer)
	if err := w.Append(ctx, rec.Bytes()); err != nil {
		t.Fatalf("the same backup with the right size: %v", err)
	}
}

// Of many clients racing for one number, one wins and the rest are told to
// look again.
func TestRacingAppendsHaveOneWinner(t *testing.T) {
	r := newRig(t)
	r.init()
	e := r.env
	w := r.client(r.tok.Writer)
	seq, hash, _ := r.client(r.tok.Reader).Head(ctx)
	r.clk.Add(time.Minute)
	var cands [][]byte
	for i := range 8 {
		var entries []cert.Entry
		entries = append(entries, cert.Entry{Serial: e.RecipCerts[0].Serial, Reason: cert.Retired, From: uint64(100 + i)})
		list, err := cert.NewList(e.Root, uint64(i+1), r.clk.Now(), entries)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := chain.New(e.Vault, seq+1, chain.Hash(hash), r.clk.Now().Unix(), chain.Revocation, chain.EncodeList(list), e.SignerCert, e.Signer)
		if err != nil {
			t.Fatal(err)
		}
		cands = append(cands, rec.Bytes())
	}
	results := make([]error, len(cands))
	var wg sync.WaitGroup
	for i, c := range cands {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = w.Append(ctx, c) }()
	}
	wg.Wait()
	wins := 0
	for _, err := range results {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, store.ErrConflict):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d clients won", wins)
	}
}

func TestARestartedServerHasTheSameChain(t *testing.T) {
	r := newRig(t)
	r.init()
	src := sampleDir(t, r.dir)
	r.clk.Add(time.Minute)
	if _, err := r.vault(r.tok.Writer).Backup(ctx, src, vault.BackupOptions{Signer: r.env.Signer, SignerCert: r.env.SignerCert}); err != nil {
		t.Fatal(err)
	}
	srv2, err := server.New(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(srv2.Handler())
	defer h.Close()
	req, _ := http.NewRequest("GET", h.URL+"/v1/vaults/"+r.env.Vault.String()+"/head", nil)
	req.Header.Set("Authorization", "Bearer "+r.tok.Reader)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), `"seq":2`) {
		t.Fatalf("head after a restart: %s", b)
	}
	// A new record still has to follow the replayed head.
	r.clk.Add(time.Minute)
	if _, err := r.vault(r.tok.Writer).Backup(ctx, src, vault.BackupOptions{Signer: r.env.Signer, SignerCert: r.env.SignerCert}); err != nil {
		t.Fatal(err)
	}
}

func TestAServerWillNotServeADamagedChain(t *testing.T) {
	r := newRig(t)
	r.init()
	rec := filepath.Join(r.cfg.Dir, r.env.Vault.String(), "records", "0000000000000001.rec")
	b, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	os.WriteFile(rec, b, 0o600)
	if _, err := server.New(r.cfg); err == nil {
		t.Fatal("a server starts on a chain that does not verify")
	}
}

// The server's clock decides retention, not the client's.
func TestRetentionIsEnforcedByTheServersClock(t *testing.T) {
	r := newRig(t)
	r.init()
	src := sampleDir(t, r.dir)
	r.clk.Add(time.Minute)
	res, err := r.vault(r.tok.Writer).Backup(ctx, src, vault.BackupOptions{Signer: r.env.Signer, SignerCert: r.env.SignerCert, Lock: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// A client whose clock is nine minutes fast thinks the lock has ended.
	fast := r.vaultWith(r.tok.Writer, func() time.Time { return r.clk.Now().Add(9 * time.Minute) })
	_, err = fast.Delete(ctx, []chain.BackupID{res.ID}, r.signer())
	if !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("got %v", err)
	}
	// Once the server's own clock passes the lock, it goes.
	r.clk.Add(6 * time.Minute)
	if _, err := r.vault(r.tok.Writer).Delete(ctx, []chain.BackupID{res.ID}, r.signer()); err != nil {
		t.Fatal(err)
	}
}

func TestAClientWithAWildClockIsRefused(t *testing.T) {
	r := newRig(t)
	r.init()
	src := sampleDir(t, r.dir)
	wild := r.vaultWith(r.tok.Writer, func() time.Time { return r.clk.Now().Add(11 * time.Minute) })
	_, err := wild.Backup(ctx, src, vault.BackupOptions{Signer: r.env.Signer, SignerCert: r.env.SignerCert})
	if err == nil {
		t.Fatal("a record dated 11 minutes ahead is accepted")
	}
}

func sha(b []byte) [32]byte { return sha256.Sum256(b) }

// A backup that lists objects another backup already lists is refused by the
// server: a delete of one would otherwise free the other's data.
func TestABackupSharingObjectsIsRefused(t *testing.T) {
	r := newRig(t)
	r.init()
	src := sampleDir(t, r.dir)
	r.clk.Add(time.Minute)
	first, err := r.vault(r.tok.Writer).Backup(ctx, src, vault.BackupOptions{Signer: r.env.Signer, SignerCert: r.env.SignerCert, Lock: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	st, _ := r.vault(r.tok.Reader).Open(ctx)
	objs := st.Backups[first.ID].Manifest.Objects
	seq, hash, _ := r.client(r.tok.Reader).Head(ctx)
	m := r.env.Manifest("shares", 0, r.env.RecipCerts, 1)
	m.Objects = append([]chain.Object(nil), objs...)
	r.clk.Add(time.Minute)
	rec, _ := chain.New(r.env.Vault, seq+1, chain.Hash(hash), r.clk.Now().Unix(), chain.Backup, m.Encode(), r.env.SignerCert, r.env.Signer)
	err = r.client(r.tok.Writer).Append(ctx, rec.Bytes())
	if !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), "already listed") {
		t.Fatalf("got %v", err)
	}
}

func TestObjectNamesAreExactlySixtyFourHexDigits(t *testing.T) {
	r := newRig(t)
	r.init()
	data := []byte("x")
	for _, name := range []string{"abcd", strings.Repeat("ab", 31), strings.Repeat("ab", 33), strings.Repeat("ab", 32) + "0"} {
		for _, method := range []string{"PUT", "GET", "HEAD"} {
			var body io.Reader
			tok := r.tok.Writer
			if method == "PUT" {
				body = bytes.NewReader(data)
			}
			if method == "GET" {
				tok = r.tok.Reader
			}
			resp, err := r.raw(method, "/objects/"+name, tok, body, int64(len(data)))
			if err != nil || resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %d digits: %v %v", method, len(name), resp, err)
			}
		}
	}
}

// The chain checks a record is not dated far ahead; only the server can check
// it is not dated far behind its own clock.
func TestABackdatedRecordIsRefused(t *testing.T) {
	r := newRig(t)
	r.init()
	src := sampleDir(t, r.dir)
	r.clk.Add(2 * time.Hour)
	old := r.vaultWith(r.tok.Writer, func() time.Time { return fixture.Start.Add(time.Minute) })
	_, err := old.Backup(ctx, src, vault.BackupOptions{Signer: r.env.Signer, SignerCert: r.env.SignerCert})
	if !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("got %v", err)
	}
}
