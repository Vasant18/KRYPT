package vault

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
)

// maxRevoked bounds how many revoked certificates a memory keeps. Past it the
// memory refuses the operation: it never forgets a revocation to make room.
const maxRevoked = 1 << 20

// ErrTooManyRevocations means the memory has no room for another revocation.
var ErrTooManyRevocations = errors.New("vault: too many revoked certificates to remember; the state file cannot take more")

// Memory is what a client remembers between runs, so a server cannot take a
// vault back to an earlier state without being noticed: the newest head it
// verified for each vault, and the revocation lists it has seen.
type Memory struct {
	path    string
	mu      sync.Mutex
	data    memoryFile
	revoked cert.Revocations // what Revoked in data says, parsed
	max     int
}

type memoryFile struct {
	Vaults map[string]rememberedHead `json:"vaults"`
	// Revoked is every revoked certificate seen, with the strictest entry for
	// each, so nothing the root has revoked is forgotten.
	Revoked []revokedEntry `json:"revoked,omitempty"`
	// Locations binds where a store is (an address or a path) to the vault it
	// holds, so a store cannot later pass off another vault as that one.
	Locations map[string]string `json:"locations,omitempty"`
}

type revokedEntry struct {
	Serial string `json:"serial"`
	Reason string `json:"reason"` // "retired" or "compromised"
	From   uint64 `json:"from"`
}

type rememberedHead struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// OpenMemory reads the memory file at path; a missing file is an empty memory.
func OpenMemory(path string) (*Memory, error) {
	m := &Memory{path: path, data: memoryFile{Vaults: map[string]rememberedHead{}, Locations: map[string]string{}},
		revoked: cert.Revocations{}, max: maxRevoked}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m.data); err != nil {
		return nil, fmt.Errorf("vault: %s: %w", path, err)
	}
	if m.data.Vaults == nil {
		m.data.Vaults = map[string]rememberedHead{}
	}
	if m.data.Locations == nil {
		m.data.Locations = map[string]string{}
	}
	for _, r := range m.data.Revoked {
		serial, err := cert.ParseSerial(r.Serial)
		reason := cert.Retired
		if r.Reason == "compromised" {
			reason = cert.Compromised
		} else if r.Reason != "retired" {
			err = errors.New("an unknown reason")
		}
		if err != nil || r.From == 0 {
			return nil, fmt.Errorf("vault: %s: a remembered revocation is not valid", path)
		}
		m.revoked.AddEntry(cert.Entry{Serial: serial, Reason: reason, From: r.From})
	}
	return m, nil
}

// Binding is the vault a location was bound to, if it was.
func (m *Memory) Binding(location string) (chain.VaultID, bool, error) {
	var id chain.VaultID
	if m == nil || location == "" {
		return id, false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.data.Locations[location]
	if !ok {
		return id, false, nil
	}
	id, err := chain.ParseVaultID(h)
	if err != nil {
		return id, false, fmt.Errorf("vault: %s: the binding for %q is not valid", m.path, location)
	}
	return id, true, nil
}

// Bind records that a location holds a vault. A location already bound to
// another vault is an error: a binding is changed by the operator, by hand.
func (m *Memory) Bind(location string, id chain.VaultID) error {
	if m == nil || location == "" || m.path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.data.Locations[location]; ok {
		if old == id.String() {
			return nil
		}
		return fmt.Errorf("vault: %q is bound to vault %s, not %s", location, old, id)
	}
	m.data.Locations[location] = id.String()
	return m.save()
}

// Head is the newest head remembered for a vault.
func (m *Memory) Head(v chain.VaultID) (*chain.Head, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.data.Vaults[v.String()]
	if !ok {
		return nil, nil
	}
	hb, err := hex.DecodeString(r.Hash)
	if err != nil || len(hb) != 32 || r.Seq == 0 {
		return nil, fmt.Errorf("vault: %s: a remembered head is not valid", m.path)
	}
	h := &chain.Head{Seq: r.Seq}
	copy(h.Hash[:], hb)
	return h, nil
}

// Revocations is every revocation remembered: the strictest entry for each
// certificate.
func (m *Memory) Revocations() cert.Revocations {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoked.Clone()
}

// Fits says whether the revocations in these lists can all be remembered,
// without remembering them: to refuse an operation before it has any effect.
func (m *Memory) Fits(lists []*cert.List) error {
	if m == nil || m.path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	merged := m.revoked.Clone()
	for _, l := range lists {
		merged.Add(l)
	}
	if len(merged) > m.max {
		return ErrTooManyRevocations
	}
	return nil
}

// Update remembers a verified head, and the revocations in the lists seen. A
// head is only ever replaced by a later one. If the revocations cannot all be
// kept it changes nothing and returns ErrTooManyRevocations.
func (m *Memory) Update(v chain.VaultID, head chain.Head, lists []*cert.List) error {
	if m == nil || m.path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	merged := m.revoked.Clone()
	for _, l := range lists {
		merged.Add(l)
	}
	if len(merged) > m.max {
		return ErrTooManyRevocations
	}
	changed := false
	if old, ok := m.data.Vaults[v.String()]; !ok || head.Seq > old.Seq {
		m.data.Vaults[v.String()] = rememberedHead{head.Seq, head.Hash.String()}
		changed = true
	}
	if !sameRevocations(merged, m.revoked) {
		m.revoked = merged
		changed = true
	}
	if !changed {
		return nil
	}
	return m.save()
}

// save writes the memory file: whole, then moved into place. The lock is held.
func (m *Memory) save() error {
	m.data.Revoked = m.data.Revoked[:0]
	for serial, e := range m.revoked {
		m.data.Revoked = append(m.data.Revoked, revokedEntry{Serial: serial.String(), Reason: e.Reason.String(), From: e.From})
	}
	slices.SortFunc(m.data.Revoked, func(a, b revokedEntry) int { return strings.Compare(a.Serial, b.Serial) })
	b, err := json.MarshalIndent(m.data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".krypt-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.path)
}

func sameRevocations(a, b cert.Revocations) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
