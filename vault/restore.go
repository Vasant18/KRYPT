package vault

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/stream"
)

var (
	// ErrNoBackup means the vault has no such backup (or it was deleted, or
	// its record is not trusted).
	ErrNoBackup = errors.New("vault: no such backup")
	// ErrNotRecipient means the key is not one the backup was wrapped to.
	ErrNotRecipient = errors.New("vault: the backup is not wrapped to this key")
	// ErrObject means an object the store returned is not the one the signed
	// manifest names.
	ErrObject = errors.New("vault: an object is not what the signed manifest says")
)

// RestoreOptions describe a restore.
type RestoreOptions struct {
	// Key opens the backup's data key.
	Key *kem.PrivateKey
	// Target is the directory to create. It must not exist, or be empty.
	Target string
	// Paths limits the restore to these paths and what is under them.
	Paths []string
	// Progress is told of each file as it is restored.
	Progress func(path string, plainBytes int64)
}

// RestoreResult says what a restore wrote.
type RestoreResult struct {
	Files, Dirs int
	Bytes       int64
}

// dataKeyFor opens a backup's data key with the recipient's key.
func dataKeyFor(st *chain.State, b *chain.BackupEntry, key *kem.PrivateKey) ([]byte, error) {
	serials := make([]cert.Serial, 0, len(b.Wraps))
	for s := range b.Wraps {
		serials = append(serials, s)
	}
	slices.SortFunc(serials, func(a, b cert.Serial) int { return strings.Compare(a.String(), b.String()) })
	for _, s := range serials {
		c := st.Certs[s]
		if c == nil {
			continue
		}
		pub, err := c.RecipientKey()
		if err != nil || !pub.Equal(key.Public()) {
			continue
		}
		return kem.Unwrap(key, wrapInfo(st.Vault, b.Manifest.ID, s), b.Wraps[s])
	}
	return nil, ErrNotRecipient
}

// objectReader reads an object and checks it against the manifest as it goes:
// its length, and at the end its hash.
type objectReader struct {
	rc   io.ReadCloser
	h    hash.Hash
	want chain.Object
	read uint64
	done bool
}

func (o *objectReader) Read(p []byte) (int, error) {
	n, err := o.rc.Read(p)
	o.read += uint64(n)
	o.h.Write(p[:n])
	if o.read > o.want.Size {
		return n, fmt.Errorf("%w: it is longer than %d bytes", ErrObject, o.want.Size)
	}
	if err == io.EOF && !o.done {
		o.done = true
		if o.read != o.want.Size {
			return n, fmt.Errorf("%w: it is %d bytes, not %d", ErrObject, o.read, o.want.Size)
		}
		if [32]byte(o.h.Sum(nil)) != o.want.Hash {
			return n, fmt.Errorf("%w: its hash differs", ErrObject)
		}
	}
	return n, err
}

func (o *objectReader) Close() error { return o.rc.Close() }

func (v *Vault) openObject(ctx context.Context, obj chain.Object) (io.ReadCloser, error) {
	rc, size, err := v.Store.GetObject(ctx, store.Hash(obj.Hash))
	if err != nil {
		return nil, fmt.Errorf("object %x: %w", obj.Hash[:8], err)
	}
	if uint64(size) != obj.Size {
		rc.Close()
		return nil, fmt.Errorf("%w: it is %d bytes, not %d", ErrObject, size, obj.Size)
	}
	return &objectReader{rc: rc, h: sha256.New(), want: obj}, nil
}

// readTree opens a backup's sealed file tree.
func (v *Vault) readTree(ctx context.Context, st *chain.State, b *chain.BackupEntry, dataKey []byte) (*Tree, error) {
	m := b.Manifest
	rc, err := v.openObject(ctx, m.Objects[0])
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	key, err := objectKey(dataKey, 0)
	if err != nil {
		return nil, err
	}
	sr, err := stream.NewReader(rc, key, objectBind(st.Vault, m.ID, 0))
	if err != nil {
		return nil, err
	}
	plain, err := io.ReadAll(io.LimitReader(sr, maxTree+1))
	if err != nil {
		return nil, fmt.Errorf("the file tree: %w", err)
	}
	if len(plain) > maxTree {
		return nil, errors.New("vault: the file tree is too large")
	}
	return DecodeTree(plain, len(m.Objects))
}

// Tree opens a backup's file tree, to list it.
func (v *Vault) Tree(ctx context.Context, id chain.BackupID, key *kem.PrivateKey) (*Tree, error) {
	st, err := v.Open(ctx)
	if err != nil {
		return nil, err
	}
	b := st.Backups[id]
	if b == nil || b.Deleted {
		return nil, ErrNoBackup
	}
	dataKey, err := dataKeyFor(st, b, key)
	if err != nil {
		return nil, err
	}
	return v.readTree(ctx, st, b, dataKey)
}

// selected reports whether an entry is in the paths asked for.
func selected(paths []string, p string) bool {
	if len(paths) == 0 {
		return true
	}
	for _, q := range paths {
		if p == q || strings.HasPrefix(p, q+"/") {
			return true
		}
	}
	return false
}

// Restore writes a backup into a new directory. It is staged beside the
// target and moved into place only when every file has been written and has
// checked out, so a failed restore leaves no target at all. Everything the
// manifest says is checked: paths stay inside the target, and each file's
// size and hash are the signed ones.
func (v *Vault) Restore(ctx context.Context, id chain.BackupID, o RestoreOptions) (*RestoreResult, error) {
	st, err := v.Open(ctx)
	if err != nil {
		return nil, err
	}
	b := st.Backups[id]
	if b == nil || b.Deleted {
		return nil, ErrNoBackup
	}
	for _, p := range o.Paths {
		if err := ValidPath(p); err != nil {
			return nil, fmt.Errorf("vault: the path %q: %w", p, err)
		}
	}
	dataKey, err := dataKeyFor(st, b, o.Key)
	if err != nil {
		return nil, err
	}
	tree, err := v.readTree(ctx, st, b, dataKey)
	if err != nil {
		return nil, err
	}
	var todo []Entry
	for _, e := range tree.Entries {
		if selected(o.Paths, e.Path) {
			todo = append(todo, e)
		}
	}
	for _, p := range o.Paths {
		if !slices.ContainsFunc(todo, func(e Entry) bool { return e.Path == p || strings.HasPrefix(e.Path, p+"/") }) {
			return nil, fmt.Errorf("vault: the backup has nothing at %q", p)
		}
	}

	target, err := filepath.Abs(o.Target)
	if err != nil {
		return nil, err
	}
	if ents, err := os.ReadDir(target); err == nil && len(ents) > 0 {
		return nil, fmt.Errorf("vault: %s is not empty", target)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var n [6]byte
	rand.Read(n[:])
	staging := target + ".krypt-restore-" + hex.EncodeToString(n[:])
	if err := os.Mkdir(staging, 0o700); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			forceRemove(staging)
		}
	}()
	root, err := os.OpenRoot(staging)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	res := &RestoreResult{}
	for _, e := range todo {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if e.Dir {
			if err := root.MkdirAll(e.Path, 0o700); err != nil {
				return nil, fmt.Errorf("vault: %q: %w", e.Path, err)
			}
			res.Dirs++
			continue
		}
		if err := v.restoreFile(ctx, root, st, b, dataKey, e); err != nil {
			return nil, fmt.Errorf("vault: %q: %w", e.Path, err)
		}
		res.Files++
		res.Bytes += int64(e.Size)
		if o.Progress != nil {
			o.Progress(e.Path, int64(e.Size))
		}
	}
	// Modes last, children before their directories, so a read-only directory
	// does not stop the files in it being written.
	for _, e := range slices.Backward(todo) {
		if err := root.Chmod(e.Path, fs.FileMode(e.Mode)); err != nil {
			return nil, fmt.Errorf("vault: %q: %w", e.Path, err)
		}
	}
	if err := root.Close(); err != nil {
		return nil, err
	}
	// Go will not rename onto a directory, even an empty one: clear the way.
	if err := os.Remove(target); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := os.Rename(staging, target); err != nil {
		return nil, err
	}
	ok = true
	return res, nil
}

func (v *Vault) restoreFile(ctx context.Context, root *os.Root, st *chain.State, b *chain.BackupEntry, dataKey []byte, e Entry) error {
	obj := b.Manifest.Objects[e.Object]
	rc, err := v.openObject(ctx, obj)
	if err != nil {
		return err
	}
	defer rc.Close()
	key, err := objectKey(dataKey, e.Object)
	if err != nil {
		return err
	}
	sr, err := stream.NewReader(rc, key, objectBind(st.Vault, b.Manifest.ID, e.Object))
	if err != nil {
		return err
	}
	if dir := filepath.Dir(e.Path); dir != "." {
		if err := root.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := root.OpenFile(e.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(sr, int64(e.Size)+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if uint64(n) != e.Size {
		return fmt.Errorf("it is %d bytes, but the manifest says %d", n, e.Size)
	}
	if [32]byte(sum.Sum(nil)) != e.Hash {
		return errors.New("its content does not match the signed hash")
	}
	return nil
}

// forceRemove deletes a staging directory even if modes were already applied.
func forceRemove(path string) {
	filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			os.Chmod(p, 0o700)
		}
		return nil
	})
	os.RemoveAll(path)
}
