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
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/store/dirstore"
)

const (
	// MaxObject is the longest object the server takes.
	MaxObject       = 16 << 40
	defaultInFlight = 64
	minToken        = 16
)

// progressTimeout is how long a client may send nothing before it is dropped.
// It is a variable so a test can shorten it.
var progressTimeout = 30 * time.Second

// Tokens are one vault's credentials. A reader can read everything. A writer
// can add objects and records, and read the chain it appends to, but not the
// stored objects: a host that only backs up can send data without being able
// to read any of it back.
type Tokens struct{ Reader, Writer string }

// Config is the server's configuration.
type Config struct {
	// Dir holds one directory per vault.
	Dir string
	// Vaults lists the vaults the server keeps and their tokens.
	Vaults map[chain.VaultID]Tokens
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Log receives one line per refused request; the standard logger if nil.
	Log *log.Logger
	// MaxInFlight is how many requests run at once; 64 when zero. More get a 503.
	MaxInFlight int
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
	mu     sync.Mutex // one append at a time
	store  *dirstore.Store
	state  *chain.State
}

// New makes a server, opening each vault and replaying its chain. A vault
// whose chain does not verify is an error: the server will not serve it.
func New(cfg Config) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = log.Default()
	}
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = defaultInFlight
	}
	s := &Server{cfg: cfg, vaults: map[chain.VaultID]*vaultState{}, sem: make(chan struct{}, cfg.MaxInFlight)}
	seen := map[string]chain.VaultID{}
	for id, t := range cfg.Vaults {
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
		st := chain.NewState(chain.Options{Now: cfg.Now})
		recs, err := ds.Records(nil, 1)
		if err != nil {
			return nil, fmt.Errorf("vault %s: %w", id, err)
		}
		for _, raw := range recs {
			if _, untrusted, err := st.Apply(raw); err != nil || untrusted != "" {
				return nil, fmt.Errorf("vault %s: its stored chain does not verify (%v %s)", id, err, untrusted)
			}
		}
		s.vaults[id] = &vaultState{id: id, tokens: t, store: ds, state: st}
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
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		default:
			fail(w, http.StatusServiceUnavailable, "too many requests at once")
			return
		}
		h(w, r, v)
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

// progressBody gives a body a deadline that moves on with every read: a
// client may take hours to send a large object, but not stop sending.
type progressBody struct {
	r  io.Reader
	rc *http.ResponseController
}

func (p progressBody) Read(b []byte) (int, error) {
	p.rc.SetReadDeadline(time.Now().Add(progressTimeout))
	return p.r.Read(b)
}

func (s *Server) putObject(w http.ResponseWriter, r *http.Request, v *vaultState) {
	h, ok := parseHash(r)
	if !ok {
		fail(w, http.StatusBadRequest, "an object is named by 64 hex digits")
		return
	}
	size := r.ContentLength
	if size < 0 || size > MaxObject {
		fail(w, http.StatusLengthRequired, "send the object's length, at most 16 TiB")
		return
	}
	_, had, _ := v.store.HasObject(r.Context(), h)
	body := progressBody{http.MaxBytesReader(w, r.Body, size), http.NewResponseController(w)}
	if err := v.store.PutObject(r.Context(), h, size, body); err != nil {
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
	raw, err := io.ReadAll(progressBody{http.MaxBytesReader(w, r.Body, chain.MaxRecord), http.NewResponseController(w)})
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
