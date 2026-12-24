package vault

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/store/dirstore"
)

// The test binary runs itself as the process that gets killed.
func TestMain(m *testing.M) {
	switch os.Getenv("KRYPT_VAULT_CHILD") {
	case "backup":
		child(true)
		return
	case "restore":
		child(false)
		return
	}
	os.Exit(m.Run())
}

// blocker stops a store call part way and says so, so the parent can kill the
// process at that exact point.
type blocker struct {
	store.Store
	marker string
	object int64 // which object to stop in, counting from 0
	at     int64 // how many bytes of it to let through first
	seen   atomic.Int64
}

func (b *blocker) stall(r io.Reader) io.Reader {
	n := b.seen.Add(1) - 1
	if n != b.object {
		return r
	}
	return io.MultiReader(io.LimitReader(r, b.at), stallReader{b.marker})
}

type stallReader struct{ marker string }

func (s stallReader) Read([]byte) (int, error) {
	os.WriteFile(s.marker, []byte("x"), 0o600)
	time.Sleep(time.Hour)
	return 0, io.EOF
}

func (b *blocker) PutObject(ctx context.Context, h store.Hash, size int64, r io.Reader) error {
	return b.Store.PutObject(ctx, h, size, b.stall(r))
}

func (b *blocker) GetObject(ctx context.Context, h store.Hash) (io.ReadCloser, int64, error) {
	rc, n, err := b.Store.GetObject(ctx, h)
	if err != nil {
		return nil, 0, err
	}
	return struct {
		io.Reader
		io.Closer
	}{b.stall(rc), rc}, n, err
}

func child(backup bool) {
	must := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "child:", err)
			os.Exit(3)
		}
	}
	unhex := func(k string) []byte {
		b, err := hex.DecodeString(os.Getenv(k))
		must(err)
		return b
	}
	root, err := sign.ParsePublicKey(unhex("K_ROOT"))
	must(err)
	signKey, err := sign.ParsePrivateKey(unhex("K_SIGNKEY"))
	must(err)
	signCert, err := cert.Parse(unhex("K_SIGNCERT"))
	must(err)
	recip, err := kem.ParsePrivateKey(unhex("K_RECIP"))
	must(err)
	ds, err := dirstore.Open(os.Getenv("K_STORE"))
	must(err)
	obj, _ := strconv.ParseInt(os.Getenv("K_OBJECT"), 10, 64)
	at, _ := strconv.ParseInt(os.Getenv("K_AT"), 10, 64)
	clock, _ := strconv.ParseInt(os.Getenv("K_NOW"), 10, 64)
	v := &Vault{Store: &blocker{Store: ds, marker: os.Getenv("K_MARKER"), object: obj, at: at}, Root: root, FirstUse: true,
		Now: func() time.Time { return time.Unix(clock, 0) }}
	if backup {
		_, err = v.Backup(context.Background(), os.Getenv("K_SRC"), BackupOptions{Signer: signKey, SignerCert: signCert})
	} else {
		id, perr := chain.ParseVaultID(os.Getenv("K_BACKUP"))
		_ = id
		must(perr)
		var bid chain.BackupID
		copy(bid[:], unhex("K_BACKUP_ID"))
		_, err = v.Restore(context.Background(), bid, RestoreOptions{Key: recip, Target: os.Getenv("K_TARGET")})
	}
	must(err)
	os.Exit(0)
}

// run starts the child, waits for its marker, and kills it there.
func (v *tv) runAndKill(t *testing.T, mode string, extra map[string]string) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "marker")
	recip, _ := v.Recips[0].Bytes()
	env := append(os.Environ(),
		"KRYPT_VAULT_CHILD="+mode,
		"K_ROOT="+hex.EncodeToString(v.Env.Root.Public().Bytes()),
		"K_SIGNKEY="+hex.EncodeToString(v.Env.Signer.Bytes()),
		"K_SIGNCERT="+hex.EncodeToString(v.SignerCert.Bytes()),
		"K_RECIP="+hex.EncodeToString(recip),
		"K_STORE="+filepath.Join(v.Dir, "vault"),
		"K_MARKER="+marker,
		"K_NOW="+strconv.FormatInt(v.Env.Now.Unix(), 10),
	)
	for k, val := range extra {
		env = append(env, k+"="+val)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = env
	var out []byte
	cmd.Stderr = writerFunc(func(p []byte) { out = append(out, p...) })
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.After(60 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the child ended before it reached the stall point: %v %s", err, out)
		case <-deadline:
			cmd.Process.Kill()
			t.Fatal("the child never reached the stall point")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cmd.Process.Kill()
	<-done
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

func TestKilledBackupsLeaveAGoodVault(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"a", randBytes(100000), 0o600}, {"b/c", randBytes(5000), 0o600}, {"d", []byte("d"), 0o600}})
	first := v.backup(t, src, 0)
	seq0, hash0, _ := v.Store.Head(ctx)
	want := 1
	// A backup has 4 objects: the three files, then the tree.
	points := [][2]int64{{0, 0}, {0, 3000}, {1, 10}, {2, 0}, {3, 0}, {3, 20}}
	if testing.Short() {
		points = [][2]int64{{1, 10}, {3, 0}}
	}
	for _, p := range points {
		t.Run(fmt.Sprintf("object %d at %d bytes", p[0], p[1]), func(t *testing.T) {
			v.runAndKill(t, "backup", map[string]string{"K_SRC": src, "K_OBJECT": strconv.FormatInt(p[0], 10), "K_AT": strconv.FormatInt(p[1], 10)})
			if seq, h, _ := v.Store.Head(ctx); seq != seq0 || h != hash0 {
				t.Fatalf("the killed backup changed the head to %d", seq)
			}
			st, err := v.V.Open(ctx)
			if err != nil || len(st.Backups) != want || len(st.Untrusted) != 0 {
				t.Fatalf("the vault after the kill: %v %v", err, st.Untrusted)
			}
			// The earlier backup still restores, and a fresh backup goes through.
			to := filepath.Join(v.Dir, "r", fmt.Sprint(p))
			os.MkdirAll(filepath.Dir(to), 0o700)
			if _, err := v.restore(t, first.ID, to); err != nil {
				t.Fatalf("the earlier backup: %v", err)
			}
			again := v.backup(t, src, 0)
			if _, err := v.restore(t, again.ID, to+"-again"); err != nil {
				t.Fatalf("the next backup: %v", err)
			}
			sameTrees(t, snapshot(t, src), snapshot(t, to+"-again"))
			// Back to the head the next case starts from.
			seq0, hash0, _ = v.Store.Head(ctx)
			first = again
			want++
		})
	}
}

func TestKilledRestoresLeaveNoTarget(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"a", randBytes(100000), 0o600}, {"b/c", randBytes(5000), 0o600}, {"d", []byte("d"), 0o600}})
	r := v.backup(t, src, 0)
	// The tree is read first (object 0), then the files in order.
	points := [][2]int64{{0, 0}, {0, 40}, {1, 0}, {1, 70000}, {2, 100}, {3, 0}}
	if testing.Short() {
		points = [][2]int64{{1, 70000}, {3, 0}}
	}
	for _, p := range points {
		t.Run(fmt.Sprintf("object %d at %d bytes", p[0], p[1]), func(t *testing.T) {
			to := filepath.Join(v.Dir, "out", fmt.Sprint(p[0], "-", p[1]))
			os.MkdirAll(filepath.Dir(to), 0o700)
			v.runAndKill(t, "restore", map[string]string{"K_TARGET": to, "K_BACKUP": v.Env.Vault.String(),
				"K_BACKUP_ID": hex.EncodeToString(r.ID[:]), "K_OBJECT": strconv.FormatInt(p[0], 10), "K_AT": strconv.FormatInt(p[1], 10)})
			if _, err := os.Stat(to); err == nil {
				t.Fatal("a killed restore left a target")
			}
			// What it did leave is a staging directory, named as one.
			left, _ := filepath.Glob(to + ".krypt-restore-*")
			if len(left) > 1 {
				t.Fatalf("staging directories: %v", left)
			}
			// A fresh restore to the same place works, and is whole.
			if _, err := v.restore(t, r.ID, to); err != nil {
				t.Fatalf("restoring again: %v", err)
			}
			sameTrees(t, snapshot(t, src), snapshot(t, to))
			for _, l := range left {
				forceRemove(l)
			}
		})
	}
}
