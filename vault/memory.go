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
	"sync"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
)

const maxRemembered = 256

// Memory is what a client remembers between runs, so a server cannot take a
// vault back to an earlier state without being noticed: the newest head it
// verified for each vault, and the revocation lists it has seen.
type Memory struct {
	path string
	mu   sync.Mutex
	data memoryFile
}

type memoryFile struct {
	Vaults map[string]rememberedHead `json:"vaults"`
	Lists  []string                  `json:"revocation_lists"` // hex of each list's encoding
}

type rememberedHead struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// OpenMemory reads the memory file at path; a missing file is an empty memory.
func OpenMemory(path string) (*Memory, error) {
	m := &Memory{path: path, data: memoryFile{Vaults: map[string]rememberedHead{}}}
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
	return m, nil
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

// Lists are the revocation lists remembered.
func (m *Memory) Lists() ([]*cert.List, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*cert.List
	for _, h := range m.data.Lists {
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("vault: %s: a remembered list is not valid", m.path)
		}
		l, err := cert.ParseList(b)
		if err != nil {
			return nil, fmt.Errorf("vault: %s: %w", m.path, err)
		}
		out = append(out, l)
	}
	return out, nil
}

// Update remembers a verified head, and the lists seen. A head is only ever
// replaced by a later one.
func (m *Memory) Update(v chain.VaultID, head chain.Head, lists []*cert.List) error {
	if m == nil || m.path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	if old, ok := m.data.Vaults[v.String()]; !ok || head.Seq > old.Seq {
		m.data.Vaults[v.String()] = rememberedHead{head.Seq, head.Hash.String()}
		changed = true
	}
	have := map[string]bool{}
	for _, h := range m.data.Lists {
		have[h] = true
	}
	for _, l := range lists {
		h := hex.EncodeToString(l.Bytes())
		if !have[h] && len(m.data.Lists) < maxRemembered {
			m.data.Lists = append(m.data.Lists, h)
			have[h] = true
			changed = true
		}
	}
	if !changed {
		return nil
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
