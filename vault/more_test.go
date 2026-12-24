package vault

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/stream"
)

func TestValidPath(t *testing.T) {
	ok := []string{"a", "a/b", "ünï/文件", "a b/c d", ".hidden", "a.b/.c", strings.Repeat("c", 255), strings.Repeat("a/", 2000) + "z"}
	bad := []string{"", "/", "/a", "a/", "a//b", ".", "..", "a/..", "../a", "a/./b", "a\x00b", "a\nb", "a\x7fb", "a\u0085b",
		strings.Repeat("c", 256), strings.Repeat("a", 4097), strings.Repeat("a/", 2100) + "z", "\xff", "a/" + strings.Repeat("c", 256)}
	for _, p := range ok {
		if err := ValidPath(p); err != nil {
			t.Errorf("%q is refused: %v", p[:min(len(p), 30)], err)
		}
	}
	for _, p := range bad {
		if ValidPath(p) == nil {
			t.Errorf("%q is accepted", p[:min(len(p), 30)])
		}
	}
}

func TestDecodeTreeRules(t *testing.T) {
	data := []byte("hello")
	f := func(p string, obj uint32) Entry { return fileEntry(p, data, obj) }
	cases := []struct {
		name    string
		entries []Entry
		objects int
		ok      bool
	}{
		{"empty", nil, 1, true},
		{"one file", []Entry{f("a", 1)}, 2, true},
		{"a directory and its file", []Entry{dirEntry("a"), f("a/b", 1)}, 2, true},
		{"a name that sorts between a directory and its children", []Entry{dirEntry("a"), f("a.b", 1), f("a/c", 2)}, 3, true},
		{"unsorted", []Entry{f("b", 1), f("a", 2)}, 3, false},
		{"a repeat", []Entry{f("a", 1), f("a", 2)}, 3, false},
		{"a file and a directory of one name", []Entry{dirEntry("a"), f("a", 1)}, 2, false},
		{"under a file", []Entry{f("a", 1), f("a/b", 2)}, 3, false},
		{"deep under a file", []Entry{f("a", 1), dirEntry("a/b"), f("a/b/c", 2)}, 3, false},
		{"a wrong object number", []Entry{f("a", 2)}, 2, false},
		{"too few objects", []Entry{f("a", 1), f("b", 2)}, 2, false},
		{"too many objects", []Entry{f("a", 1)}, 3, false},
		{"setuid", []Entry{{Path: "a", Mode: 0o4755, Object: 1}}, 2, false},
		{"mode 0777", []Entry{{Path: "a", Mode: 0o777, Object: 1}}, 2, true},
		{"a directory with a size", []Entry{{Path: "d", Dir: true, Size: 1}}, 1, false},
		{"a directory with a hash", []Entry{{Path: "d", Dir: true, Hash: [32]byte{1}}}, 1, false},
		{"a directory with an object", []Entry{{Path: "d", Dir: true, Object: 1}}, 2, false},
		{"a long path", []Entry{f(strings.Repeat("a", 4097), 1)}, 2, false},
		{"a long component", []Entry{f(strings.Repeat("a", 256), 1)}, 2, false},
	}
	for _, c := range cases {
		_, err := DecodeTree((&Tree{Entries: c.entries}).Encode(), c.objects)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// counting counts the bytes a store hands out for objects.
type counting struct {
	store.Store
	n atomic.Int64
}

func (c *counting) GetObject(ctx context.Context, h store.Hash) (io.ReadCloser, int64, error) {
	rc, n, err := c.Store.GetObject(ctx, h)
	if err != nil {
		return nil, 0, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.TeeReader(rc, countingWriter{&c.n}), rc}, n, nil
}

type countingWriter struct{ n *atomic.Int64 }

func (c countingWriter) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return len(p), nil }

// A file the tree says is small is not read to the end if it is not.
func TestRestoreStopsAtTheDeclaredSize(t *testing.T) {
	v := newVault(t)
	big := randBytes(2 << 20)
	tree := (&Tree{Entries: []Entry{{Path: "a", Mode: 0o600, Size: 10, Hash: sum32(big[:10]), Object: 1}}}).Encode()
	id := v.forge(t, forged{tree: tree, files: [][]byte{big}})
	c := &counting{Store: v.Store}
	v.V.Store = c
	if _, err := v.restore(t, id, filepath.Join(v.Dir, "x")); err == nil {
		t.Fatal("the restore succeeded")
	}
	if n := c.n.Load(); n > 256<<10 {
		t.Fatalf("%d bytes were read for a file declared to be 10", n)
	}
}

// The manifest names the exact ciphertext: a different encryption of the same
// file, under the same key, opens but is not the object that was signed.
func TestTheSignedCiphertextIsWhatIsRead(t *testing.T) {
	v := newVault(t)
	data := []byte("some file")
	dk := randBytes(32)
	var id chain.BackupID
	copy(id[:], randBytes(16))
	tree := (&Tree{Entries: []Entry{fileEntry("a", data, 1)}}).Encode()
	v.forge(t, forged{tree: tree, files: [][]byte{data}, dataKey: dk, id: id})
	if _, err := v.restore(t, id, filepath.Join(v.Dir, "ok")); err != nil {
		t.Fatalf("the original: %v", err)
	}
	st, _ := v.V.Open(ctx)
	name := st.Backups[id].Manifest.Objects[1].Hash
	key, _ := objectKey(dk, 1)
	var again bytes.Buffer
	if err := stream.Seal(&again, bytes.NewReader(data), key, objectBind(st.Vault, id, 1)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(objectPathOf(v.Dir, name), again.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	err := failsCleanly(t, v, id, "another encryption of the same file")
	if !errors.Is(err, ErrObject) || !strings.Contains(err.Error(), "hash") {
		t.Errorf("got %v", err)
	}
}

func objectPathOf(dir string, h [32]byte) string {
	const hexd = "0123456789abcdef"
	x := make([]byte, 0, 64)
	for _, b := range h {
		x = append(x, hexd[b>>4], hexd[b&15])
	}
	return filepath.Join(dir, "vault", "objects", string(x[:2]), string(x[2:]))
}

// liar serves an object with a length that does not match what it declares.
type liar struct {
	store.Store
	extra bool
	drop  bool
}

func (l *liar) GetObject(ctx context.Context, h store.Hash) (io.ReadCloser, int64, error) {
	rc, n, err := l.Store.GetObject(ctx, h)
	if err != nil {
		return nil, 0, err
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	switch {
	case l.extra:
		b = append(b, 0)
	case l.drop:
		b = b[:len(b)-1]
	}
	return io.NopCloser(bytes.NewReader(b)), n, nil
}

func TestAnObjectOfTheWrongLengthIsSaidSo(t *testing.T) {
	for name, tc := range map[string]struct {
		l    liar
		want string
	}{"longer": {liar{extra: true}, "longer than"}, "shorter": {liar{drop: true}, "bytes, not"}} {
		t.Run(name, func(t *testing.T) {
			v := newVault(t)
			src := filepath.Join(v.Dir, "src")
			writeTree(t, src, []file{{"a", []byte("some file"), 0o600}})
			r := v.backup(t, src, 0)
			tc.l.Store = v.Store
			v.V.Store = &tc.l
			_, err := v.restore(t, r.ID, filepath.Join(v.Dir, "x"))
			if !errors.Is(err, ErrObject) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want ErrObject mentioning %q", err, tc.want)
			}
		})
	}
}

func TestPartialRestoreKeepsToComponentBoundaries(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"docs/notes/a.txt", []byte("a"), 0o600}, {"docs/notes2/b.txt", []byte("b"), 0o600}, {"docs/notesx", []byte("x"), 0o600}})
	r := v.backup(t, src, 0)
	to := filepath.Join(v.Dir, "part")
	if _, err := v.restore(t, r.ID, to, "docs/notes"); err != nil {
		t.Fatal(err)
	}
	got := snapshot(t, to)
	if _, ok := got["docs/notes/a.txt"]; !ok {
		t.Fatal("the asked-for file is missing")
	}
	for p := range got {
		if strings.HasPrefix(p, "docs/notes2") || p == "docs/notesx" {
			t.Errorf("%s was restored for a path that only shares a name prefix", p)
		}
	}
}

// Modes apply last and children first: a directory with no permissions still
// holds the files restored into it.
func TestDirectoryModesApplyLast(t *testing.T) {
	v := newVault(t)
	data := []byte("inside")
	tree := (&Tree{Entries: []Entry{
		{Path: "locked", Dir: true, Mode: 0},
		fileEntry("locked/f", data, 1),
		{Path: "ro", Dir: true, Mode: 0o500},
		fileEntry("ro/g", data, 2),
	}}).Encode()
	id := v.forge(t, forged{tree: tree, files: [][]byte{data, data}})
	to := filepath.Join(v.Dir, "out")
	if _, err := v.restore(t, id, to); err != nil {
		t.Fatalf("a directory with no permissions: %v", err)
	}
	info, err := os.Lstat(filepath.Join(to, "locked"))
	if err != nil || info.Mode().Perm() != 0 {
		t.Fatalf("locked: %v %v", info, err)
	}
	os.Chmod(filepath.Join(to, "locked"), 0o700)
	os.Chmod(filepath.Join(to, "ro"), 0o700)
	if b, _ := os.ReadFile(filepath.Join(to, "locked", "f")); string(b) != "inside" {
		t.Error("the file in the locked directory is missing")
	}
}

func TestSkipReasons(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"real", []byte("x"), 0o600}})
	os.Symlink("real", filepath.Join(src, "link"))
	mkfifo(t, filepath.Join(src, "pipe"))
	os.WriteFile(filepath.Join(src, "bad\x01name"), []byte("z"), 0o600)
	r := v.backup(t, src, 0)
	all := strings.Join(r.Skipped, "\n")
	for _, want := range []string{"a symbolic link", "not a file or directory", "cannot be restored"} {
		if !strings.Contains(all, want) {
			t.Errorf("no skip reason %q in:\n%s", want, all)
		}
	}
}

// Names that sort apart from the order a walk visits them in.
func TestTreeOrderIsByteOrder(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"x/y.txt", []byte("y"), 0o600}, {"x.txt", []byte("x"), 0o600}, {"x-1/z", []byte("z"), 0o600}, {"x0", []byte("0"), 0o600}})
	r := v.backup(t, src, 0)
	to := filepath.Join(v.Dir, "out")
	if _, err := v.restore(t, r.ID, to); err != nil {
		t.Fatal(err)
	}
	sameTrees(t, snapshot(t, src), snapshot(t, to))
}

// A client that only reads still remembers what it saw.
func TestAReadingClientRemembersToo(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	snap := filepath.Join(v.Dir, "snap")
	copyDir(t, filepath.Join(v.Dir, "vault"), snap)
	v.backup(t, src, 0)

	m, _ := OpenMemory(filepath.Join(v.Dir, "reader-state.json"))
	reader := &Vault{Store: v.Store, Root: v.Env.Root.Public(), ID: v.Env.Vault, Location: "reader-store", Memory: m, Now: v.V.Now}
	if _, err := reader.Open(ctx); err != nil {
		t.Fatal(err)
	}
	old, _ := openDir(t, snap)
	reader.Store = old
	if _, err := reader.Open(ctx); !errors.Is(err, chain.ErrRollback) {
		t.Fatalf("a reader's view rolled back: %v", err)
	}
	if h, _ := m.Head(v.Env.Vault); h == nil || h.Seq != 3 {
		t.Fatalf("remembered head %v", h)
	}
}

func TestRotatingAfterADelete(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:2])
	gone := v.backup(t, src, 0)
	keep := v.backup(t, src, 0)
	v.Wait(time.Minute)
	if _, err := v.V.Delete(ctx, []chain.BackupID{gone.ID}, v.signer()); err != nil {
		t.Fatal(err)
	}
	_, newCert := v.NewRecipient("new")
	v.Wait(time.Minute)
	n, err := v.V.RotateRecipient(ctx, RotateRecipientOptions{Old: v.Recips[0], New: newCert, Signer: v.signer()})
	if err != nil || n != 1 {
		t.Fatalf("rewrapped %d: %v", n, err)
	}
	st, _ := v.V.Open(ctx)
	if st.Backups[keep.ID].Wraps[newCert.Serial] == nil || st.Backups[gone.ID].Wraps[newCert.Serial] != nil {
		t.Fatal("the wrong backups were rewrapped")
	}
}

func TestMessages(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	r := v.backup(t, src, 0)
	full := filepath.Join(v.Dir, "full")
	os.Mkdir(full, 0o700)
	os.WriteFile(filepath.Join(full, "x"), []byte("x"), 0o600)
	if _, err := v.restore(t, r.ID, full); err == nil || !strings.HasSuffix(err.Error(), full+" is not empty") {
		t.Errorf("a non-empty target: %v", err)
	}
	k3, c3 := v.NewSigner("three")
	if err := v.V.ChangeSigner(ctx, ChangeSignerOptions{New: Signer{c3, k3}}); err == nil || !strings.Contains(err.Error(), "revocation list") {
		t.Errorf("a takeover without a list: %v", err)
	}
}

// sizeLiar says an object is a byte longer than it is.
type sizeLiar struct{ store.Store }

func (l sizeLiar) GetObject(ctx context.Context, h store.Hash) (io.ReadCloser, int64, error) {
	rc, n, err := l.Store.GetObject(ctx, h)
	return rc, n + 1, err
}

// An object whose declared size is not the signed one is refused before any of
// it is read.
func TestAWrongDeclaredSizeIsRefusedBeforeReading(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"a", randBytes(100000), 0o600}})
	r := v.backup(t, src, 0)
	c := &counting{Store: sizeLiar{v.Store}}
	v.V.Store = c
	if _, err := v.restore(t, r.ID, filepath.Join(v.Dir, "x")); !errors.Is(err, ErrObject) {
		t.Fatalf("got %v", err)
	}
	if n := c.n.Load(); n != 0 {
		t.Fatalf("%d bytes were read of an object with the wrong declared size", n)
	}
}
