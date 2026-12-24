package vault

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/krypt/internal/wire"
)

const (
	treeVersion  = 1
	maxPath      = 4096
	maxComponent = 255
	maxEntries   = 1 << 20
	// maxTree bounds the tree's plaintext: what a hostile manifest could make
	// a restore read into memory.
	maxTree = 512 << 20

	typeFile = 1
	typeDir  = 2
)

// Entry is one file or directory in a backup.
type Entry struct {
	Path   string // slash separated, relative
	Dir    bool
	Mode   uint32 // permission bits only
	Size   uint64 // of the plaintext
	Hash   [32]byte
	Object uint32 // the file's place among the manifest's objects; 0 for a directory
}

// Tree is the file tree a backup holds, sealed in its first object.
type Tree struct{ Entries []Entry }

// Encode is the tree's canonical encoding. Entries must be in the order
// Validate requires.
func (t *Tree) Encode() []byte {
	var w wire.Writer
	w.U8(treeVersion)
	w.U32(uint32(len(t.Entries)))
	for _, e := range t.Entries {
		w.String(e.Path)
		if e.Dir {
			w.U8(typeDir)
		} else {
			w.U8(typeFile)
		}
		w.U32(e.Mode)
		w.U64(e.Size)
		w.Raw(e.Hash[:])
		w.U32(e.Object)
	}
	return w.Bytes()
}

// ValidPath says whether a path may be restored: relative, clean, made of
// ordinary names. A hostile manifest cannot name anything outside the target.
func ValidPath(p string) error {
	if p == "" || len(p) > maxPath || !utf8.ValidString(p) {
		return errors.New("a path is 1 to 4096 bytes of UTF-8")
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return errors.New("a path has a control character")
		}
	}
	for _, c := range strings.Split(p, "/") {
		switch {
		case c == "" || c == "." || c == "..":
			return errors.New("a path has an empty, . or .. component")
		case len(c) > maxComponent:
			return errors.New("a path component is longer than 255 bytes")
		}
	}
	return nil
}

// DecodeTree reads a tree and checks it: entries in strict byte order of their
// paths, every path valid, nothing under a file, modes that are permission
// bits only, and each file naming its own object. objects is how many objects
// the manifest lists, the tree's own included.
func DecodeTree(b []byte, objects int) (*Tree, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != treeVersion {
		return nil, fmt.Errorf("vault: tree: unknown version %d", v)
	}
	n := r.Count(maxEntries)
	t := &Tree{Entries: make([]Entry, 0, min(n, 4096))}
	files := map[string]bool{}
	var nfiles uint32
	for range n {
		var e Entry
		e.Path = r.String(maxPath)
		typ := r.U8()
		e.Mode = r.U32()
		e.Size = r.U64()
		copy(e.Hash[:], r.Raw(32))
		e.Object = r.U32()
		if r.Err() != nil {
			break
		}
		if err := ValidPath(e.Path); err != nil {
			return nil, fmt.Errorf("vault: tree: %q: %w", e.Path, err)
		}
		if k := len(t.Entries); k > 0 && t.Entries[k-1].Path >= e.Path {
			return nil, errors.New("vault: tree: entries are not in order, or a path is repeated")
		}
		if e.Mode > 0o777 {
			return nil, fmt.Errorf("vault: tree: %q: mode %o is more than permission bits", e.Path, e.Mode)
		}
		switch typ {
		case typeDir:
			e.Dir = true
			if e.Size != 0 || e.Hash != [32]byte{} || e.Object != 0 {
				return nil, fmt.Errorf("vault: tree: directory %q has file fields", e.Path)
			}
		case typeFile:
			nfiles++
			if e.Object != nfiles {
				return nil, fmt.Errorf("vault: tree: %q names object %d, want %d", e.Path, e.Object, nfiles)
			}
			files[e.Path] = true
		default:
			return nil, fmt.Errorf("vault: tree: %q has unknown type %d", e.Path, typ)
		}
		t.Entries = append(t.Entries, e)
	}
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("vault: tree: %w", err)
	}
	for _, e := range t.Entries {
		for p := e.Path; ; {
			i := strings.LastIndexByte(p, '/')
			if i < 0 {
				break
			}
			p = p[:i]
			if files[p] {
				return nil, fmt.Errorf("vault: tree: %q is under the file %q", e.Path, p)
			}
		}
	}
	if int(nfiles)+1 != objects {
		return nil, fmt.Errorf("vault: tree: %d files, but the manifest has %d objects", nfiles, objects)
	}
	return t, nil
}

// sortEntries puts entries in the order a tree needs: byte order of paths.
func sortEntries(es []Entry) {
	slices.SortFunc(es, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
}
