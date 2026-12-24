package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/suite"
)

// failsCleanly checks a restore failed and left nothing behind: no target, no
// staging directory, and nothing written beside the target.
func failsCleanly(t *testing.T, v *tv, id chain.BackupID, what string) error {
	t.Helper()
	outside := filepath.Join(v.Dir, "outside")
	os.MkdirAll(outside, 0o700)
	os.WriteFile(filepath.Join(outside, "canary"), []byte("untouched"), 0o600)
	before := listDir(t, v.Dir)
	to := filepath.Join(v.Dir, "target")
	_, err := v.restore(t, id, to)
	if err == nil {
		t.Errorf("%s: the restore succeeded", what)
		return nil
	}
	if _, serr := os.Stat(to); serr == nil {
		t.Errorf("%s: a target was left behind", what)
	}
	if after := listDir(t, v.Dir); after != before {
		t.Errorf("%s: the directory changed:\nbefore %s\nafter  %s", what, before, after)
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "canary")); string(b) != "untouched" {
		t.Errorf("%s: a file outside the target was changed", what)
	}
	return err
}

func listDir(t *testing.T, dir string) string {
	t.Helper()
	var names []string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		names = append(names, e.Name())
		if e.Name() == "outside" {
			sub, _ := os.ReadDir(filepath.Join(dir, "outside"))
			for _, s := range sub {
				names = append(names, "outside/"+s.Name())
			}
		}
	}
	return strings.Join(names, ",")
}

func TestATamperedObjectIsRefused(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"a.txt", randBytes(200000), 0o600}, {"b.txt", []byte("small"), 0o600}})
	r := v.backup(t, src, 0)
	objs := objectNames(t, v.Dir)
	if len(objs) != 3 {
		t.Fatalf("%d objects", len(objs))
	}
	for _, p := range objs {
		orig, _ := os.ReadFile(p)
		mods := map[string][]byte{
			"first byte":     flip(orig, 0),
			"middle byte":    flip(orig, len(orig)/2),
			"last byte":      flip(orig, len(orig)-1),
			"truncated":      orig[:len(orig)-1],
			"extended":       append(bytes.Clone(orig), 0),
			"emptied":        {},
			"another's":      randBytes(len(orig)),
			"bytes inserted": append(bytes.Clone(orig[:30]), orig[10:]...),
		}
		for name, bad := range mods {
			os.WriteFile(p, bad, 0o600)
			failsCleanly(t, v, r.ID, fmt.Sprintf("%s of %s", name, filepath.Base(p)))
		}
		os.WriteFile(p, orig, 0o600)
		os.Remove(p)
		failsCleanly(t, v, r.ID, "a missing "+filepath.Base(p))
		os.WriteFile(p, orig, 0o600)
	}
	if _, err := v.restore(t, r.ID, filepath.Join(v.Dir, "good")); err != nil {
		t.Fatalf("the untouched vault no longer restores: %v", err)
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

func TestATamperedRecordIsRefused(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	rec := filepath.Join(v.Dir, "vault", "records", recordFile(2))
	orig, _ := os.ReadFile(rec)
	for _, i := range []int{0, 5, 60, len(orig) / 2, len(orig) - 1} {
		os.WriteFile(rec, flip(orig, i), 0o600)
		if _, err := v.V.Open(ctx); err == nil {
			t.Errorf("record 2 with byte %d changed opens", i)
		}
	}
}

func recordFile(seq int) string { return fmt.Sprintf("%016d.rec", seq) }

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		b, _ := os.ReadFile(p)
		return os.WriteFile(dst, b, 0o600)
	})
}

func TestRollbackAndForkAreNoticedAcrossRuns(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	// A copy of the store as it is now: head 2.
	snap := filepath.Join(v.Dir, "snap")
	copyDir(t, filepath.Join(v.Dir, "vault"), snap)
	v.backup(t, src, 0) // head 3, remembered
	// Rollback: serve the copy.
	old, _ := openDir(t, snap)
	rolled := *v.V
	rolled.Store = old
	if _, err := rolled.Open(ctx); !errors.Is(err, chain.ErrRollback) {
		t.Fatalf("a rolled-back store: %v", err)
	}
	// Fork: the copy grows its own third record.
	seq, h, _ := old.Head(ctx)
	m := v.Env.Manifest("a different third", 0, v.RecipCerts, 2)
	altRec, err := chain.New(v.Env.Vault, seq+1, chain.Hash(h), v.Env.Now.Unix(), chain.Backup, m.Encode(), v.SignerCert, v.Env.Signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Append(ctx, altRec.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := rolled.Open(ctx); !errors.Is(err, chain.ErrFork) {
		t.Fatalf("a forked store: %v", err)
	}
	// A client with no memory cannot tell: that is what the memory is for.
	fresh := rolled
	fresh.Memory = nil
	if _, err := fresh.Open(ctx); err != nil {
		t.Fatalf("with no memory the forked vault is a valid vault: %v", err)
	}
}

// forged describes a backup the signer signs but whose contents are hostile.
type forged struct {
	tree    []byte
	files   [][]byte
	mutate  func(m *chain.Manifest)
	dataKey []byte
	id      chain.BackupID
}

// forge makes a backup the signer signs, straight into the store: no client
// checks stand in the way of a hostile one.
func (v *tv) forge(t *testing.T, f forged) chain.BackupID {
	t.Helper()
	st, err := v.V.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, dk := f.id, f.dataKey
	if id == (chain.BackupID{}) {
		rand.Read(id[:])
	}
	if dk == nil {
		dk = randBytes(32)
	}
	var objs []chain.Object
	tobj, err := v.V.putBytes(ctx, f.tree, dk, st.Vault, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	objs = append(objs, tobj)
	for i, data := range f.files {
		o, err := v.V.putBytes(ctx, data, dk, st.Vault, id, uint32(i+1))
		if err != nil {
			t.Fatal(err)
		}
		objs = append(objs, o)
	}
	m := &chain.Manifest{ID: id, Name: "forged", AEAD: suite.AES256GCMStream, Objects: objs}
	for _, c := range st.Recipients {
		pub, _ := c.RecipientKey()
		w, err := kem.Wrap(pub, wrapInfo(st.Vault, id, c.Serial), dk)
		if err != nil {
			t.Fatal(err)
		}
		m.Wraps = append(m.Wraps, chain.Wrap{Recipient: c.Serial, Wrapped: w})
	}
	if f.mutate != nil {
		f.mutate(m)
	}
	v.Wait(time.Minute)
	rec, err := chain.New(st.Vault, st.Head.Seq+1, st.Head.Hash, v.Env.Now.Unix(), chain.Backup, m.Encode(), v.SignerCert, v.Env.Signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Store.Append(ctx, rec.Bytes()); err != nil {
		t.Fatal(err)
	}
	return id
}

func sum32(b []byte) [32]byte { return sha256sum(b) }

func fileEntry(path string, data []byte, obj uint32) Entry {
	return Entry{Path: path, Mode: 0o600, Size: uint64(len(data)), Hash: sum32(data), Object: obj}
}

func dirEntry(path string) Entry { return Entry{Path: path, Dir: true, Mode: 0o700} }

func TestHostileManifests(t *testing.T) {
	data := []byte("hello")
	long := strings.Repeat("a", 5000)
	comp := strings.Repeat("c", 300)
	good := func(es ...Entry) []byte { return (&Tree{Entries: es}).Encode() }

	cases := []struct {
		name  string
		tree  []byte
		files [][]byte
		mut   func(*chain.Manifest)
	}{
		{"a parent path", good(fileEntry("../escape", data, 1)), [][]byte{data}, nil},
		{"a parent in the middle", good(fileEntry("a/../../escape", data, 1)), [][]byte{data}, nil},
		{"an absolute path", good(fileEntry("/tmp/krypt-escape", data, 1)), [][]byte{data}, nil},
		{"an empty component", good(fileEntry("a//b", data, 1)), [][]byte{data}, nil},
		{"a dot component", good(fileEntry("./a", data, 1)), [][]byte{data}, nil},
		{"a trailing slash", good(fileEntry("a/", data, 1)), [][]byte{data}, nil},
		{"a NUL", good(fileEntry("a\x00b", data, 1)), [][]byte{data}, nil},
		{"a newline", good(fileEntry("a\nb", data, 1)), [][]byte{data}, nil},
		{"an escape sequence", good(fileEntry("a\x1b[2Jb", data, 1)), [][]byte{data}, nil},
		{"a long path", good(fileEntry(long, data, 1)), [][]byte{data}, nil},
		{"a long component", good(fileEntry(comp, data, 1)), [][]byte{data}, nil},
		{"entries out of order", good(fileEntry("b", data, 1), fileEntry("a", data, 2)), [][]byte{data, data}, nil},
		{"a repeated path", good(fileEntry("a", data, 1), fileEntry("a", data, 2)), [][]byte{data, data}, nil},
		{"a file under a file", good(fileEntry("a", data, 1), fileEntry("a/b", data, 2)), [][]byte{data, data}, nil},
		{"a directory under a file", good(fileEntry("a", data, 1), dirEntry("a/b")), [][]byte{data}, nil},
		{"a setuid mode", good(Entry{Path: "a", Mode: 0o4755, Size: 5, Hash: sum32(data), Object: 1}), [][]byte{data}, nil},
		{"a sticky mode", good(Entry{Path: "d", Dir: true, Mode: 0o1777}), nil, nil},
		{"a wrong object number", good(fileEntry("a", data, 2)), [][]byte{data}, nil},
		{"two files, one object", good(fileEntry("a", data, 1), fileEntry("b", data, 1)), [][]byte{data}, nil},
		{"a directory with a size", good(Entry{Path: "d", Dir: true, Mode: 0o700, Size: 9}), nil, nil},
		{"a file the manifest lacks", good(fileEntry("a", data, 1), fileEntry("b", data, 2)), [][]byte{data}, nil},
		{"an object no file uses", good(fileEntry("a", data, 1)), [][]byte{data, data}, nil},
		{"a size that is too small", good(Entry{Path: "a", Mode: 0o600, Size: 3, Hash: sum32(data), Object: 1}), [][]byte{data}, nil},
		{"a size that is too big", good(Entry{Path: "a", Mode: 0o600, Size: 1 << 62, Hash: sum32(data), Object: 1}), [][]byte{data}, nil},
		{"a hash that is wrong", good(Entry{Path: "a", Mode: 0o600, Size: 5, Hash: [32]byte{1}, Object: 1}), [][]byte{data}, nil},
		{"an object that is not the file's", good(fileEntry("a", []byte("other"), 1)), [][]byte{data}, nil},
		{"no objects listed", good(), nil, func(m *chain.Manifest) { m.Objects = nil }},
		{"the tree's size wrong", good(fileEntry("a", data, 1)), [][]byte{data}, func(m *chain.Manifest) { m.Objects[0].Size++ }},
		{"a file object's size wrong", good(fileEntry("a", data, 1)), [][]byte{data}, func(m *chain.Manifest) { m.Objects[1].Size-- }},
		{"a file object's hash wrong", good(fileEntry("a", data, 1)), [][]byte{data}, func(m *chain.Manifest) { m.Objects[1].Hash[0] ^= 1 }},
		{"an object the store lacks", good(fileEntry("a", data, 1)), [][]byte{data}, func(m *chain.Manifest) { m.Objects[1].Hash = [32]byte{7} }},
		{"a tree that is not a tree", []byte("not a tree"), nil, nil},
		{"a tree with too many entries", tooMany(), nil, nil},
		{"an empty tree body", nil, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := newVault(t)
			id := v.forge(t, forged{tree: c.tree, files: c.files, mutate: c.mut})
			failsCleanly(t, v, id, c.name)
		})
	}
}

func tooMany() []byte {
	var w wire.Writer
	w.U8(treeVersion)
	w.U32(maxEntries + 1)
	return w.Bytes()
}

// An object is bound to its backup: with the data key in the attacker's hands
// (a signer who makes both backups), one backup's object still does not open
// as another's.
func TestObjectsAreBoundToTheirBackup(t *testing.T) {
	v := newVault(t)
	data := []byte("some file")
	dk := randBytes(32)
	tree := (&Tree{Entries: []Entry{fileEntry("a", data, 1)}}).Encode()
	a := v.forge(t, forged{tree: tree, files: [][]byte{data}, dataKey: dk})
	if _, err := v.restore(t, a, filepath.Join(v.Dir, "a")); err != nil {
		t.Fatalf("the honest forgery restores: %v", err)
	}
	st, _ := v.V.Open(ctx)
	// The same data key, another backup, the first backup's objects.
	b := v.forge(t, forged{tree: tree, files: [][]byte{data}, dataKey: dk, mutate: func(m *chain.Manifest) {
		m.Objects = st.Backups[a].Manifest.Objects
	}})
	failsCleanly(t, v, b, "another backup's objects")
}

func TestObjectsAreBoundToTheirVault(t *testing.T) {
	v := newVault(t)
	data := []byte("some file")
	dk := randBytes(32)
	var id chain.BackupID
	rand.Read(id[:])
	tree := (&Tree{Entries: []Entry{fileEntry("a", data, 1)}}).Encode()
	a := v.forge(t, forged{tree: tree, files: [][]byte{data}, dataKey: dk, id: id})
	stA, _ := v.V.Open(ctx)

	// A second vault with the same keys and the same backup ID and data key.
	w := newVaultLike(t, v)
	w.forge(t, forged{tree: tree, files: [][]byte{data}, dataKey: dk, id: id, mutate: func(m *chain.Manifest) {
		m.Objects = stA.Backups[a].Manifest.Objects
	}})
	// The objects are in the first vault's store: put them in the second's.
	for _, p := range objectNames(t, v.Dir) {
		b, _ := os.ReadFile(p)
		dst := filepath.Join(w.Dir, "vault", "objects", filepath.Base(filepath.Dir(p)), filepath.Base(p))
		os.MkdirAll(filepath.Dir(dst), 0o700)
		os.WriteFile(dst, b, 0o600)
	}
	failsCleanly(t, w, id, "an object from another vault")
}

// newVaultLike makes a second vault with the first's keys and its own ID.
func newVaultLike(t *testing.T, v *tv) *tv {
	t.Helper()
	w2 := &tv{Env: v.Env, Dir: t.TempDir()}
	w2.Store, _ = openDir(t, filepath.Join(w2.Dir, "vault"))
	w2.Mem = filepath.Join(w2.Dir, "state.json")
	m, _ := OpenMemory(w2.Mem)
	var id chain.VaultID
	rand.Read(id[:])
	w2.V = &Vault{Store: w2.Store, Root: v.Env.Root.Public(), ID: id, Location: "second-store", Memory: m, Now: func() time.Time { return v.Env.Now }}
	if _, err := w2.V.Init(ctx, InitOptions{Name: "second", Policy: v.Policy, Signer: v.Env.Signer, SignerCert: v.SignerCert, Recipients: v.RecipCerts, Vault: id}); err != nil {
		t.Fatal(err)
	}
	return w2
}

// A wrapped key is bound to its backup: another backup's wrap does not open.
func TestWrappedKeysAreBoundToTheirBackup(t *testing.T) {
	v := newVault(t)
	data := []byte("some file")
	tree := (&Tree{Entries: []Entry{fileEntry("a", data, 1)}}).Encode()
	a := v.forge(t, forged{tree: tree, files: [][]byte{data}})
	st, _ := v.V.Open(ctx)
	b := v.forge(t, forged{tree: tree, files: [][]byte{data}, mutate: func(m *chain.Manifest) { m.Wraps = st.Backups[a].Manifest.Wraps }})
	err := failsCleanly(t, v, b, "another backup's wrapped key")
	if err != nil && !errors.Is(err, kem.ErrOpen) {
		t.Errorf("want ErrOpen, got %v", err)
	}
}

// A backup whose cipher the vault does not accept never reaches a restore: its
// record is not trusted.
func TestBackupsWithARefusedCipherAreNotInTheVault(t *testing.T) {
	v := newVault(t)
	data := []byte("x")
	tree := (&Tree{Entries: []Entry{fileEntry("a", data, 1)}}).Encode()
	id := v.forge(t, forged{tree: tree, files: [][]byte{data}, mutate: func(m *chain.Manifest) { m.AEAD = 0x7777 }})
	if _, err := v.restore(t, id, filepath.Join(v.Dir, "x")); !errors.Is(err, ErrNoBackup) {
		t.Fatalf("got %v", err)
	}
}
