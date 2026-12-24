// Package server is kryptd: a blind store over HTTPS. It keeps encrypted
// objects and the record chain of each vault it is given, and it can read none
// of the data. What it does check is the chain: a record that is not signed by
// the vault's signer, does not follow the head, lists objects it does not hold,
// or deletes a locked backup is refused. So a stolen upload token can add
// garbage objects, but cannot rewrite history.
package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/store/dirstore"
)

const (
	// MaxObject is the longest object the server takes by default.
	MaxObject = 16 << 40

	defaultInFlight  = 64
	defaultPerVault  = 16
	defaultWindow    = 10 * time.Second
	defaultMinRate   = 16 << 10 // bytes per second
	defaultHeaderMax = 16 << 10
	minToken         = 16
)

// Tokens are one vault's credentials. A reader can read everything. A writer
// can add objects and records, and read the chain it appends to, but not the
// stored objects: a host that only backs up can send data without being able
// to read any of it back.
type Tokens struct{ Reader, Writer string }

// VaultConfig is what an operator provisions for one vault: who may use it,
// and the root key it must be rooted in. A vault is created only here, never
// by a request: a genesis record under any other root is refused.
type VaultConfig struct {
	Tokens Tokens
	Root   *sign.PublicKey
}

// Config is the server's configuration.
type Config struct {
	// Dir holds one directory per vault.
	Dir string
	// Vaults lists the vaults the server keeps.
	Vaults map[chain.VaultID]VaultConfig
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Log receives one line per refused request; the standard logger if nil.
	Log *log.Logger

	// MaxInFlight is how many requests run at once over all vaults (64 when
	// zero), and MaxPerVault how many one vault may have (16 when zero), so one
	// vault's credentials, or one slow client, cannot take every slot. More get
	// a 503.
	MaxInFlight int
	MaxPerVault int
	// A transfer, in either direction, must move at least MinRate bytes a
	// second, judged over each Window (16 KiB/s over 10 s when zero), and may
	// never stall for a whole Window. A client that is slower is dropped.
	Window  time.Duration
	MinRate int64
	// MaxObject is the longest object taken; 16 TiB when zero.
	MaxObject int64
	// The HTTP server's own limits: how long a request's headers may take
	// (10 s), how long an idle connection lives (60 s), and how large headers
	// may be (16 KiB).
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
}

func (c *Config) defaults() {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = log.Default()
	}
	if c.MaxInFlight <= 0 {
		c.MaxInFlight = defaultInFlight
	}
	if c.MaxPerVault <= 0 {
		c.MaxPerVault = defaultPerVault
	}
	if c.Window <= 0 {
		c.Window = defaultWindow
	}
	if c.MinRate <= 0 {
		c.MinRate = defaultMinRate
	}
	if c.MaxObject <= 0 || c.MaxObject > MaxObject {
		c.MaxObject = MaxObject
	}
	if c.ReadHeaderTimeout <= 0 {
		c.ReadHeaderTimeout = 10 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 60 * time.Second
	}
	if c.MaxHeaderBytes <= 0 {
		c.MaxHeaderBytes = defaultHeaderMax
	}
}

// Server serves vaults.
type Server struct {
	cfg    Config
	vaults map[chain.VaultID]*vaultState
	sem    chan struct{}
}

type vaultState struct {
	id     chain.VaultID
	tokens Tokens
	slots  chan struct{} // this vault's share of the concurrency budget
	mu     sync.Mutex    // one append at a time
	store  *dirstore.Store
	state  *chain.State
}

// New makes a server, opening each vault and replaying its chain against the
// root the operator gave for it. A vault whose chain does not verify, or is
// rooted elsewhere, is an error: the server will not serve it.
func New(cfg Config) (*Server, error) {
	cfg.defaults()
	s := &Server{cfg: cfg, vaults: map[chain.VaultID]*vaultState{}, sem: make(chan struct{}, cfg.MaxInFlight)}
	seen := map[string]chain.VaultID{}
	for id, vc := range cfg.Vaults {
		t := vc.Tokens
		if vc.Root == nil {
			return nil, fmt.Errorf("vault %s: no root key was given: a vault is provisioned under the root its genesis must name", id)
		}
		if len(t.Reader) < minToken || len(t.Writer) < minToken {
			return nil, fmt.Errorf("vault %s: tokens are at least %d characters", id, minToken)
		}
		if t.Reader == t.Writer {
			return nil, fmt.Errorf("vault %s: the reader and writer tokens must differ", id)
		}
		for _, tok := range []string{t.Reader, t.Writer} {
			if other, dup := seen[tok]; dup {
				return nil, fmt.Errorf("vault %s shares a token with vault %s", id, other)
			}
			seen[tok] = id
		}
		ds, err := dirstore.Open(vaultDir(cfg.Dir, id))
		if err != nil {
			return nil, err
		}
		st := chain.NewState(chain.Options{Root: vc.Root, Now: cfg.Now})
		recs, err := ds.Records(nil, 1)
		if err != nil {
			return nil, fmt.Errorf("vault %s: %w", id, err)
		}
		for _, raw := range recs {
			if _, untrusted, err := st.Apply(raw); err != nil || untrusted != "" {
				return nil, fmt.Errorf("vault %s: its stored chain does not verify under the root given for it (%v %s)", id, err, untrusted)
			}
		}
		s.vaults[id] = &vaultState{id: id, tokens: t, slots: make(chan struct{}, min(cfg.MaxPerVault, cfg.MaxInFlight)), store: ds, state: st}
	}
	return s, nil
}

func vaultDir(root string, id chain.VaultID) string { return root + "/" + id.String() }

// Handler is the HTTP API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("PUT /v1/vaults/{vault}/objects/{hash}", s.guard(write, s.putObject))
	mux.HandleFunc("HEAD /v1/vaults/{vault}/objects/{hash}", s.guard(either, s.headObject))
	mux.HandleFunc("GET /v1/vaults/{vault}/objects/{hash}", s.guard(read, s.getObject))
	mux.HandleFunc("POST /v1/vaults/{vault}/records", s.guard(write, s.postRecord))
	mux.HandleFunc("GET /v1/vaults/{vault}/records", s.guard(either, s.getRecords))
	mux.HandleFunc("GET /v1/vaults/{vault}/head", s.guard(either, s.getHead))
	return mux
}

type role int

const (
	read role = iota
	write
	either
)

func bearer(r *http.Request) string {
	const p = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) > len(p) && h[:len(p)] == p {
		return h[len(p):]
	}
	return ""
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// guard finds the vault, checks the token for the role, and limits how many
// requests run at once. An unknown vault and a wrong token look the same.
func (s *Server) guard(need role, h func(http.ResponseWriter, *http.Request, *vaultState)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := chain.ParseVaultID(r.PathValue("vault"))
		v := s.vaults[id]
		tok := bearer(r)
		ok := false
		if err == nil && v != nil {
			isR, isW := eq(tok, v.tokens.Reader), eq(tok, v.tokens.Writer)
			switch need {
			case read:
				ok = isR
			case write:
				ok = isW
			case either:
				ok = isR || isW
			}
		}
		if !ok {
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		// A vault's share first, then the whole budget: neither one vault nor
		// one client can take every slot, and neither queues without end.
		select {
		case v.slots <- struct{}{}:
			defer func() { <-v.slots }()
		default:
			fail(w, http.StatusServiceUnavailable, "too many requests at once for this vault")
			return
		}
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		default:
			fail(w, http.StatusServiceUnavailable, "too many requests at once")
			return
		}
		h(newRateWriter(w, s.cfg), r, v)
	}
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func parseHash(r *http.Request) (store.Hash, bool) {
	var h store.Hash
	s := r.PathValue("hash")
	if len(s) != 64 {
		return h, false
	}
	for i := range h {
		b, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return h, false
		}
		h[i] = byte(b)
	}
	return h, true
}

var errTooSlow = errors.New("the transfer is slower than the server allows")

// meter holds a transfer to a pace. Each read or write must finish within one
// window, and over each window the bytes moved must come to at least the
// minimum rate: a client that trickles a byte at a time is as unwelcome as one
// that stops.
type meter struct {
	window time.Duration
	min    int64
	start  time.Time
	n      int64
}

func newMeter(cfg Config) *meter {
	return &meter{window: cfg.Window, min: cfg.MinRate, start: time.Now()}
}

// account notes n bytes moved, and returns errTooSlow at the end of a window
// that did not move enough.
func (m *meter) account(n int) error {
	m.n += int64(n)
	if el := time.Since(m.start); el >= m.window {
		if m.n < int64(float64(m.min)*el.Seconds()) {
			return errTooSlow
		}
		m.start, m.n = time.Now(), 0
	}
	return nil
}

// progressBody reads a request body at the pace the meter allows.
type progressBody struct {
	r  io.Reader
	rc *http.ResponseController
	m  *meter
}

func (p *progressBody) Read(b []byte) (int, error) {
	p.rc.SetReadDeadline(time.Now().Add(p.m.window))
	n, err := p.r.Read(b)
	if serr := p.m.account(n); serr != nil {
		return n, serr
	}
	return n, err
}

// rateWriter writes a response at the pace the meter allows, with a deadline on
// every write, so a client that does not read cannot hold a slot.
type rateWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
	m  *meter
}

func newRateWriter(w http.ResponseWriter, cfg Config) *rateWriter {
	return &rateWriter{ResponseWriter: w, rc: http.NewResponseController(w), m: newMeter(cfg)}
}

func (w *rateWriter) Write(b []byte) (int, error) {
	w.rc.SetWriteDeadline(time.Now().Add(w.m.window))
	n, err := w.ResponseWriter.Write(b)
	if serr := w.m.account(n); serr != nil && err == nil {
		err = serr
	}
	return n, err
}

// Unwrap lets a ResponseController reach the connection.
func (w *rateWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// body is a request's body, held to the pace.
func (s *Server) body(w http.ResponseWriter, r *http.Request, max int64) io.Reader {
	return &progressBody{r: http.MaxBytesReader(w, r.Body, max), rc: http.NewResponseController(w), m: newMeter(s.cfg)}
}

func (s *Server) putObject(w http.ResponseWriter, r *http.Request, v *vaultState) {
	h, ok := parseHash(r)
	if !ok {
		fail(w, http.StatusBadRequest, "an object is named by 64 hex digits")
		return
	}
	size := r.ContentLength
	if size < 0 || size > s.cfg.MaxObject {
		fail(w, http.StatusLengthRequired, fmt.Sprintf("send the object's length, at most %d bytes", s.cfg.MaxObject))
		return
	}
	_, had, _ := v.store.HasObject(r.Context(), h)
	if err := v.store.PutObject(r.Context(), h, size, s.body(w, r, size)); err != nil {
		switch {
		case errors.Is(err, store.ErrHash):
			fail(w, http.StatusUnprocessableEntity, "the bytes do not hash to the name, or are not the length sent")
		case errors.Is(err, store.ErrRefused):
			fail(w, http.StatusUnprocessableEntity, err.Error())
		default:
			s.cfg.Log.Printf("kryptd: put object: %v", err)
			fail(w, http.StatusInternalServerError, "the object could not be stored")
		}
		return
	}
	if had {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) headObject(w http.ResponseWriter, r *http.Request, v *vaultState) {
	h, ok := parseHash(r)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	size, found, err := v.store.HasObject(r.Context(), h)
	switch {
	case err != nil:
		w.WriteHeader(http.StatusInternalServerError)
	case !found:
		w.WriteHeader(http.StatusNotFound)
	default:
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
	}
}

func (s *Server) getObject(w http.ResponseWriter, r *http.Request, v *vaultState) {
	h, ok := parseHash(r)
	if !ok {
		fail(w, http.StatusBadRequest, "an object is named by 64 hex digits")
		return
	}
	rc, size, err := v.store.GetObject(r.Context(), h)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, "no such object")
		return
	}
	if err != nil {
		s.cfg.Log.Printf("kryptd: get object: %v", err)
		fail(w, http.StatusInternalServerError, "the object could not be read")
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	io.Copy(w, rc)
}

// postRecord appends a record if it is the next one and verifies.
func (s *Server) postRecord(w http.ResponseWriter, r *http.Request, v *vaultState) {
	raw, err := io.ReadAll(s.body(w, r, chain.MaxRecord))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "the record could not be read (at most 64 MiB)")
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	p, err := v.state.Prepare(raw)
	if err != nil {
		code := http.StatusUnprocessableEntity
		if errors.Is(err, chain.ErrOutOfOrder) {
			code = http.StatusConflict
		}
		if errors.Is(err, chain.ErrRoot) {
			err = errors.New("the genesis names a root other than the one this vault was provisioned with")
		}
		s.cfg.Log.Printf("kryptd: vault %s: refused a record: %v", v.id, err)
		fail(w, code, err.Error())
		return
	}
	if p.Untrusted != "" {
		s.cfg.Log.Printf("kryptd: vault %s: refused record %d: %s", v.id, p.Rec.Seq, p.Untrusted)
		fail(w, http.StatusUnprocessableEntity, "the record would not be trusted: "+p.Untrusted)
		return
	}
	if p.Rec.Vault != v.id {
		fail(w, http.StatusUnprocessableEntity, "the record is for another vault")
		return
	}
	if why := s.serverChecks(r, v, p.Rec); why != "" {
		s.cfg.Log.Printf("kryptd: vault %s: refused record %d: %s", v.id, p.Rec.Seq, why)
		fail(w, http.StatusUnprocessableEntity, why)
		return
	}
	var gone []chain.Object
	if p.Rec.Kind == chain.Delete {
		if ids, err := chain.DecodeDelete(p.Rec.Body); err == nil {
			for _, id := range ids {
				if b := v.state.Backups[id]; b != nil {
					gone = append(gone, b.Manifest.Objects...)
				}
			}
		}
	}
	if err := v.store.Append(r.Context(), raw); err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		s.cfg.Log.Printf("kryptd: append: %v", err)
		fail(w, http.StatusInternalServerError, "the record could not be stored")
		return
	}
	p.Commit(v.state)
	if err := v.free(r.Context(), gone); err != nil {
		s.cfg.Log.Printf("kryptd: free: %v", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(headJSON{v.state.Head.Seq, v.state.Head.Hash.String()})
}

// free removes objects no live backup still lists, so a locked backup's data
// is never freed by another's deletion. The caller holds the vault's lock.
func (v *vaultState) free(ctx context.Context, objs []chain.Object) error {
	var first error
	for _, o := range v.state.Unreferenced(objs) {
		if err := v.store.Free(ctx, store.Hash(o.Hash)); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// serverChecks are what only a server can check: its clock, and what it holds.
func (s *Server) serverChecks(r *http.Request, v *vaultState, rec *chain.Record) string {
	now := s.cfg.Now()
	if d := time.Unix(rec.Time, 0).Sub(now); d > 10*time.Minute || d < -10*time.Minute {
		return "the record's time is more than ten minutes from the server's clock"
	}
	switch rec.Kind {
	case chain.Backup:
		m, err := chain.DecodeManifest(rec.Body)
		if err != nil {
			return err.Error()
		}
		for _, o := range m.Objects {
			size, ok, _ := v.store.HasObject(r.Context(), store.Hash(o.Hash))
			if !ok {
				return fmt.Sprintf("the backup lists the object %x, which the server does not hold", o.Hash[:8])
			}
			if uint64(size) != o.Size {
				return fmt.Sprintf("the object %x is %d bytes here, not %d", o.Hash[:8], size, o.Size)
			}
		}
	case chain.Delete:
		ids, err := chain.DecodeDelete(rec.Body)
		if err != nil {
			return err.Error()
		}
		for _, id := range ids {
			if b := v.state.Backups[id]; b != nil && b.Manifest.LockUntil > now.Unix() {
				return fmt.Sprintf("backup %s is locked until %s by the server's clock", id, time.Unix(b.Manifest.LockUntil, 0).UTC().Format(time.RFC3339))
			}
		}
	}
	return ""
}

// getRecords sends the records from ?from= on, each as a 4-byte length and the
// record.
func (s *Server) getRecords(w http.ResponseWriter, r *http.Request, v *vaultState) {
	from, _ := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
	recs, err := v.store.Records(r.Context(), from)
	if err != nil {
		s.cfg.Log.Printf("kryptd: records: %v", err)
		fail(w, http.StatusInternalServerError, "the records could not be read")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	var n [4]byte
	for _, rec := range recs {
		binary.BigEndian.PutUint32(n[:], uint32(len(rec)))
		w.Write(n[:])
		w.Write(rec)
	}
}

type headJSON struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

func (s *Server) getHead(w http.ResponseWriter, r *http.Request, v *vaultState) {
	seq, h, err := v.store.Head(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, "the head could not be read")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(headJSON{seq, chain.Hash(h).String()})
}

// HTTPServer is an http.Server for the handler with the configured limits on
// headers and idle connections. It sets no overall read or write timeout,
// because objects are large; every transfer is held to a pace instead.
func (s *Server) HTTPServer(tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
		IdleTimeout:       s.cfg.IdleTimeout,
		MaxHeaderBytes:    s.cfg.MaxHeaderBytes,
	}
}
