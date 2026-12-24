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
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

// maxRevoked bounds how many revoked certificates a memory keeps, over all
// roots. Past it the memory refuses the operation: it never forgets a
// revocation to make room.
const maxRevoked = 1 << 20

// ErrTooManyRevocations means the memory has no room for another revocation.
var ErrTooManyRevocations = errors.New("vault: too many revoked certificates to remember; the state file cannot take more")

// Memory is what a client remembers between runs, so a server cannot take a
// vault back to an earlier state without being noticed: the newest head it
// verified for each vault, and the revocation lists it has seen.
type Memory struct {
	path string
	mu   sync.Mutex
	data memoryFile
	// revoked is what Revoked in data says, parsed, by the root whose lists
	// said it: a root's revocations speak for its own vaults only.
	revoked map[sign.KeyID]cert.Revocations
	listNum map[sign.KeyID]uint64
	max     int
}

type memoryFile struct {
	Vaults map[string]rememberedHead `json:"vaults"`
	// Revoked is every revoked certificate seen, with the strictest entry for
	// each and the root that revoked it, so nothing a root has revoked is
	// forgotten and nothing a root has revoked is applied to another's vaults.
	Revoked []revokedEntry `json:"revoked,omitempty"`
	// ListNumbers is the highest revocation list number seen from each root. It
	// is shown to the operator; verification does not depend on it, because
	// lists only add to what is revoked.
	ListNumbers map[string]uint64 `json:"list_numbers,omitempty"`
	// Locations binds where a store is (an address or a path) to the vault it
	// holds, so a store cannot later pass off another vault as that one.
	Locations map[string]string `json:"locations,omitempty"`
}

type revokedEntry struct {
	Root   string `json:"root"` // the root's key ID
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
		revoked: map[sign.KeyID]cert.Revocations{}, listNum: map[sign.KeyID]uint64{}, max: maxRevoked}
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
		root, err := parseKeyID(r.Root)
		serial, serr := cert.ParseSerial(r.Serial)
		reason := cert.Retired
		if r.Reason == "compromised" {
			reason = cert.Compromised
		} else if r.Reason != "retired" {
			err = errors.New("an unknown reason")
		}
		if err != nil || serr != nil || r.From == 0 {
			return nil, fmt.Errorf("vault: %s: a remembered revocation is not valid", path)
		}
		m.add(root, cert.Entry{Serial: serial, Reason: reason, From: r.From})
	}
	for k, n := range m.data.ListNumbers {
		root, err := parseKeyID(k)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("vault: %s: a remembered list number is not valid", path)
		}
		m.listNum[root] = n
	}
	return m, nil
}

func parseKeyID(s string) (sign.KeyID, error) {
	var id sign.KeyID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, errors.New("a key ID is 32 hex digits")
	}
	copy(id[:], b)
	return id, nil
}

// add merges one entry into a root's set.
func (m *Memory) add(root sign.KeyID, e cert.Entry) {
	set := m.revoked[root]
	if set == nil {
		set = cert.Revocations{}
		m.revoked[root] = set
	}
	set.AddEntry(e)
}

func (m *Memory) count() int {
	n := 0
	for _, set := range m.revoked {
		n += len(set)
	}
	return n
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

// Revocations is what one root has revoked, as far as this client has seen:
// the strictest entry for each certificate. What other roots revoked is not in
// it.
func (m *Memory) Revocations(root *sign.PublicKey) cert.Revocations {
	if m == nil || root == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoked[root.ID()].Clone()
}

// ListNumber is the highest revocation list number seen from a root.
func (m *Memory) ListNumber(root *sign.PublicKey) uint64 {
	if m == nil || root == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listNum[root.ID()]
}

// merged is the root's set with the lists merged in, after checking the root
// signed each list: a memory takes no one's word for what a root revoked.
func (m *Memory) merged(root *sign.PublicKey, lists []*cert.List) (cert.Revocations, int, error) {
	pol := suite.Policy{Sigs: []suite.Sig{root.Scheme}}
	set := m.revoked[root.ID()].Clone()
	if set == nil {
		set = cert.Revocations{}
	}
	for _, l := range lists {
		if err := l.Check(root, pol); err != nil {
			return nil, 0, fmt.Errorf("vault: a revocation list that this root did not sign: %w", err)
		}
		set.Add(l)
	}
	total := m.count() - len(m.revoked[root.ID()]) + len(set)
	if total > m.max {
		return nil, 0, ErrTooManyRevocations
	}
	return set, total, nil
}

// Fits says whether the revocations in these lists, from this root, can all be
// remembered, without remembering them: to refuse an operation before it has
// any effect.
func (m *Memory) Fits(root *sign.PublicKey, lists []*cert.List) error {
	if m == nil || m.path == "" || len(lists) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, _, err := m.merged(root, lists)
	return err
}

// Update remembers a verified head, and the revocations in the lists seen,
// under the root that signed them. A head is only ever replaced by a later one,
// and a head with no sequence number is not remembered.
// If the revocations cannot all be kept it changes nothing and returns
// ErrTooManyRevocations.
func (m *Memory) Update(v chain.VaultID, head chain.Head, root *sign.PublicKey, lists []*cert.List) error {
	if m == nil || m.path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	set, _, err := m.merged(root, lists)
	if err != nil {
		return err
	}
	changed := false
	if old, ok := m.data.Vaults[v.String()]; head.Seq != 0 && (!ok || head.Seq > old.Seq) {
		m.data.Vaults[v.String()] = rememberedHead{head.Seq, head.Hash.String()}
		changed = true
	}
	if !sameRevocations(set, m.revoked[root.ID()]) {
		m.revoked[root.ID()] = set
		changed = true
	}
	for _, l := range lists {
		if l.Number > m.listNum[root.ID()] {
			m.listNum[root.ID()] = l.Number
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return m.save()
}

// save writes the memory file: whole, then moved into place. The lock is held.
func (m *Memory) save() error {
	m.data.Revoked = m.data.Revoked[:0]
	for root, set := range m.revoked {
		for serial, e := range set {
			m.data.Revoked = append(m.data.Revoked, revokedEntry{Root: hex.EncodeToString(root[:]), Serial: serial.String(), Reason: e.Reason.String(), From: e.From})
		}
	}
	slices.SortFunc(m.data.Revoked, func(a, b revokedEntry) int { return strings.Compare(a.Root+a.Serial, b.Root+b.Serial) })
	m.data.ListNumbers = map[string]uint64{}
	for root, n := range m.listNum {
		m.data.ListNumbers[hex.EncodeToString(root[:])] = n
	}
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
