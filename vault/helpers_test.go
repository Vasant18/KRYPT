package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/store/dirstore"
)

var ctx = context.Background()

// tv is a vault under test: a fixture's keys, a directory store, and a client.
type tv struct {
	*fixture.Env
	V     *Vault
	Store *dirstore.Store
	Dir   string
	Mem   string
}

func (v *tv) signer() Signer { return Signer{v.SignerCert, v.Env.Signer} }

func newVault(t testing.TB) *tv {
	t.Helper()
	e := fixture.New(t)
	dir := t.TempDir()
	st, err := dirstore.Open(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	mem := filepath.Join(dir, "state.json")
	m, err := OpenMemory(mem)
	if err != nil {
		t.Fatal(err)
	}
	v := &tv{Env: e, Store: st, Dir: dir, Mem: mem}
	v.V = &Vault{Store: st, Root: e.Root.Public(), ID: e.Vault, Location: "test-store", Memory: m, Now: func() time.Time { return v.Now }}
	if _, err := v.V.Init(ctx, InitOptions{Name: "alice's vault", Policy: e.Policy, Signer: e.Signer, SignerCert: e.SignerCert, Recipients: e.RecipCerts, Vault: e.Vault}); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v *tv) backup(t testing.TB, src string, lock time.Duration) *BackupResult {
	t.Helper()
	v.Wait(time.Minute)
	r, err := v.V.Backup(ctx, src, BackupOptions{Signer: v.Env.Signer, SignerCert: v.SignerCert, Name: "test", Lock: lock})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (v *tv) restore(t testing.TB, id chain.BackupID, to string, paths ...string) (*RestoreResult, error) {
	t.Helper()
	return v.V.Restore(ctx, id, RestoreOptions{Key: v.Recips[0], Target: to, Paths: paths})
}

// file describes one entry of a sample tree.
type file struct {
	path string
	data []byte // nil for a directory
	mode os.FileMode
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func writeTree(t testing.TB, root string, files []file) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f.path)
		if f.data == nil {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, f.mode); err != nil {
			t.Fatal(err)
		}
	}
	// Directory modes last.
	for _, f := range slices.Backward(files) {
		if f.data == nil && f.mode != 0 {
			os.Chmod(filepath.Join(root, f.path), f.mode)
		}
	}
}

func sampleFiles() []file {
	return []file{
		{"readme.txt", []byte("hello\n"), 0o644},
		{"empty", []byte{}, 0o600},
		{"bin/tool", randBytes(70000), 0o755},
		{"docs", nil, 0o755},
		{"docs/notes/deep/er/file.md", []byte("# deep\n"), 0o640},
		{"docs/big.bin", randBytes(3*stream64k + 5), 0o600},
		{"docs/exact.bin", randBytes(stream64k), 0o600},
		{"unicode/ünï cödé 文件.txt", []byte("naïve"), 0o600},
		{"spaces in name/a b.txt", []byte("x"), 0o600},
		{"private", nil, 0o700},
		{"private/secret.key", randBytes(32), 0o400},
		{"x/y.txt", []byte("y"), 0o600},
		{"x.txt", []byte("x"), 0o600},
	}
}

const stream64k = 64 << 10

// snapshot reads a directory into a comparable listing: path, mode, content.
type item struct {
	mode os.FileMode
	data []byte
	dir  bool
}

func snapshot(t testing.TB, root string) map[string]item {
	t.Helper()
	out := map[string]item{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		it := item{mode: info.Mode().Perm(), dir: d.IsDir()}
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			it.data = b
		}
		out[filepath.ToSlash(rel)] = it
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTrees(t testing.TB, want, got map[string]item) {
	t.Helper()
	for p, w := range want {
		g, ok := got[p]
		switch {
		case !ok:
			t.Errorf("%s is missing", p)
		case g.dir != w.dir:
			t.Errorf("%s: directory is %v, want %v", p, g.dir, w.dir)
		case g.mode != w.mode:
			t.Errorf("%s: mode %v, want %v", p, g.mode, w.mode)
		case !bytes.Equal(g.data, w.data):
			t.Errorf("%s: content differs (%d bytes, want %d)", p, len(g.data), len(w.data))
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s is extra", p)
		}
	}
}

// mkfifo makes a special file a backup must skip.
func mkfifo(t testing.TB, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("no fifos here:", err)
	}
}

func objectNames(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(filepath.Join(dir, "vault", "objects"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			out = append(out, p)
		}
		return nil
	})
	slices.Sort(out)
	return out
}

func mustCert(t testing.TB, e *fixture.Env, c *cert.Certificate) *cert.Certificate { return c }

func fixtureOther(t testing.TB) *fixture.Env { return fixture.New(t) }

func emptyStore(t testing.TB) *dirstore.Store {
	t.Helper()
	s, err := dirstore.Open(filepath.Join(t.TempDir(), "v"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sha256sum(b []byte) [32]byte { return sha256.Sum256(b) }

func openDir(t testing.TB, dir string) (*dirstore.Store, error) {
	t.Helper()
	s, err := dirstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, nil
}

func writeFile(t testing.TB, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
