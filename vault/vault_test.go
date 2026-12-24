package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/suite"
)

func TestBackupAndRestore(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles())
	r := v.backup(t, src, 0)
	if r.Files != 11 || r.Dirs != 9 || r.Seq != 2 || len(r.Skipped) != 0 {
		t.Fatalf("result: %+v", r)
	}
	if r.Bytes != int64(6+0+70000+7+3*stream64k+5+stream64k+len("naïve")+1+32+1+1) {
		t.Errorf("bytes: %d", r.Bytes)
	}
	to := filepath.Join(v.Dir, "out")
	res, err := v.restore(t, r.ID, to)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 11 || res.Dirs != 9 {
		t.Errorf("restore result: %+v", res)
	}
	sameTrees(t, snapshot(t, src), snapshot(t, to))
	// The staging directory is gone.
	if m, _ := filepath.Glob(to + ".krypt-restore-*"); len(m) != 0 {
		t.Errorf("staging left behind: %v", m)
	}
}

func TestEveryRecipientCanRestore(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:3])
	r := v.backup(t, src, 0)
	os.Mkdir(filepath.Join(v.Dir, "out"), 0o700)
	for i, k := range v.Recips {
		to := filepath.Join(v.Dir, "out", string(rune('a'+i)))
		if _, err := v.V.Restore(ctx, r.ID, RestoreOptions{Key: k, Target: to}); err != nil {
			t.Fatalf("recipient %d: %v", i, err)
		}
	}
	stranger, _ := kem.Generate(suite.XWing)
	_, err := v.V.Restore(ctx, r.ID, RestoreOptions{Key: stranger, Target: filepath.Join(v.Dir, "nope")})
	if !errors.Is(err, ErrNotRecipient) {
		t.Fatalf("a stranger's key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(v.Dir, "nope")); err == nil {
		t.Error("a target was made for a key that does not open the backup")
	}
}

func TestPartialRestore(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles())
	r := v.backup(t, src, 0)
	to := filepath.Join(v.Dir, "part")
	if _, err := v.restore(t, r.ID, to, "docs/notes", "readme.txt"); err != nil {
		t.Fatal(err)
	}
	got := snapshot(t, to)
	// The ancestor "docs" is made, plain, so the file has somewhere to go.
	if len(got) != 6 || got["docs/notes/deep/er/file.md"].data == nil || string(got["readme.txt"].data) != "hello\n" {
		t.Fatalf("partial restore wrote %d entries", len(got))
	}
	if _, ok := got["docs/big.bin"]; ok {
		t.Error("a file outside the paths was restored")
	}
	// "docs/not" is not a prefix of "docs/notes" at a component boundary.
	if _, err := v.restore(t, r.ID, filepath.Join(v.Dir, "p2"), "docs/not"); err == nil {
		t.Error("a path that is only a name prefix matches")
	}
	if _, err := v.restore(t, r.ID, filepath.Join(v.Dir, "p3"), "../etc"); err == nil {
		t.Error("a path outside the backup is accepted")
	}
}

func TestSkippedEntries(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"real.txt", []byte("x"), 0o600}, {"sub", nil, 0o700}, {"sub/y.txt", []byte("y"), 0o600}})
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(src, "dirlink")); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, filepath.Join(src, "pipe"))
	os.WriteFile(filepath.Join(src, "new\nline"), []byte("z"), 0o600)
	r := v.backup(t, src, 0)
	if r.Files != 2 || len(r.Skipped) != 4 {
		t.Fatalf("files %d, skipped %q", r.Files, r.Skipped)
	}
	to := filepath.Join(v.Dir, "out")
	if _, err := v.restore(t, r.ID, to); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(t, to); len(got) != 3 {
		t.Fatalf("restored %d entries", len(got))
	}
}

func TestEmptyDirectoryBackup(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	os.Mkdir(src, 0o700)
	r := v.backup(t, src, 0)
	to := filepath.Join(v.Dir, "out")
	if res, err := v.restore(t, r.ID, to); err != nil || res.Files != 0 {
		t.Fatal(res, err)
	}
	if fi, err := os.Stat(to); err != nil || !fi.IsDir() {
		t.Fatal("the target is not a directory")
	}
}

func TestRestoreTargets(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:2])
	r := v.backup(t, src, 0)
	full := filepath.Join(v.Dir, "full")
	os.Mkdir(full, 0o700)
	os.WriteFile(filepath.Join(full, "mine"), []byte("keep"), 0o600)
	if _, err := v.restore(t, r.ID, full); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("a non-empty target: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(full, "mine")); string(b) != "keep" {
		t.Error("a refused restore touched the target")
	}
	empty := filepath.Join(v.Dir, "empty")
	os.Mkdir(empty, 0o700)
	if _, err := v.restore(t, r.ID, empty); err != nil {
		t.Errorf("an empty target: %v", err)
	}
	if _, err := v.restore(t, r.ID, filepath.Join(v.Dir, "no", "parent")); err == nil {
		t.Error("a target with no parent is accepted")
	}
	if m, _ := filepath.Glob(filepath.Join(v.Dir, "*.krypt-restore-*")); len(m) != 0 {
		t.Errorf("staging left behind: %v", m)
	}
}

func TestAnUnknownBackup(t *testing.T) {
	v := newVault(t)
	if _, err := v.restore(t, chain.BackupID{1}, filepath.Join(v.Dir, "x")); !errors.Is(err, ErrNoBackup) {
		t.Fatalf("got %v", err)
	}
}

func TestBackupNeedsTheCurrentSigner(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	k2, c2 := v.NewSigner("other")
	_, err := v.V.Backup(ctx, src, BackupOptions{Signer: k2, SignerCert: c2})
	if !errors.Is(err, ErrNotSigner) {
		t.Fatalf("another signer: %v", err)
	}
	// The right certificate with another key.
	_, err = v.V.Backup(ctx, src, BackupOptions{Signer: k2, SignerCert: v.SignerCert})
	if !errors.Is(err, ErrNotSigner) {
		t.Fatalf("the right certificate, the wrong key: %v", err)
	}
	if _, err := v.V.Backup(ctx, src, BackupOptions{}); !errors.Is(err, ErrNotSigner) {
		t.Fatalf("no signer: %v", err)
	}
	if _, err := v.V.Backup(ctx, src, BackupOptions{Signer: v.Env.Signer, SignerCert: v.SignerCert, Name: "bad\x00name"}); err == nil {
		t.Error("a name with a control character is accepted")
	}
}

func TestNoRootNoVault(t *testing.T) {
	v := newVault(t)
	v.V.Root = nil
	if _, err := v.V.Open(ctx); err == nil {
		t.Fatal("a vault opens with no root to trust")
	}
	v.V.Root = fixtureOther(t).Root.Public()
	if _, err := v.V.Open(ctx); !errors.Is(err, chain.ErrRoot) {
		t.Fatalf("another root: %v", err)
	}
}

func TestInitRefusals(t *testing.T) {
	v := newVault(t)
	if _, err := v.V.Init(ctx, InitOptions{Name: "again", Policy: v.Policy, Signer: v.Env.Signer, SignerCert: v.SignerCert, Recipients: v.RecipCerts}); err == nil {
		t.Error("a second vault in one store")
	}
	empty := newVault(t)
	fresh := &Vault{Store: emptyStore(t), Root: empty.Env.Root.Public(), Now: empty.V.Now}
	if _, err := fresh.Init(ctx, InitOptions{Name: "x", Policy: empty.Policy, Signer: empty.Env.Signer, SignerCert: empty.SignerCert}); err == nil {
		t.Error("a vault with no recipients")
	}
	if _, err := fresh.Open(ctx); !errors.Is(err, ErrEmpty) {
		t.Errorf("opening an empty store: %v", err)
	}
	_ = store.ErrConflict
	_ = time.Second
}
