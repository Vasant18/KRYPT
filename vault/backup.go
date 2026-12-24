package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/stream"
	"github.com/Vasant18/krypt/suite"
)

// BackupOptions describe one backup.
type BackupOptions struct {
	Signer     *sign.PrivateKey
	SignerCert *cert.Certificate
	// Name labels the backup in listings.
	Name string
	// Lock keeps the backup from deletion for this long, counted from the
	// record's time; 0 for no lock.
	Lock time.Duration
	// TempDir holds each file's ciphertext while it is uploaded; the system's
	// when empty.
	TempDir string
	// Progress is told of each file as it is stored.
	Progress func(path string, plainBytes int64)
}

// BackupResult says what a backup stored.
type BackupResult struct {
	ID      chain.BackupID
	Seq     uint64
	Files   int
	Dirs    int
	Bytes   int64 // plaintext
	Stored  int64 // ciphertext
	Skipped []string
}

// skippable says why an entry is left out, or "" if it is backed up.
func skippable(name string, typ fs.FileMode) string {
	switch {
	case typ.IsDir() || typ.IsRegular():
	case typ&fs.ModeSymlink != 0:
		return "a symbolic link"
	default:
		return "not a file or directory"
	}
	if ValidPath(name) != nil {
		return "a name that cannot be restored (not UTF-8, a control character, or too long)"
	}
	return ""
}

// Backup stores the directory dir as a new backup and returns what it did.
// Files are read through an os.Root, so a link cannot lead the walk outside
// dir. Symbolic links and special files are skipped and reported.
func (v *Vault) Backup(ctx context.Context, dir string, o BackupOptions) (*BackupResult, error) {
	st, err := v.Open(ctx)
	if err != nil {
		return nil, err
	}
	if err := checkSigner(st, o.SignerCert, o.Signer); err != nil {
		return nil, err
	}
	if len(o.Name) > 256 || !utf8.ValidString(o.Name) || strings.IndexFunc(o.Name, unicode.IsControl) >= 0 {
		return nil, errors.New("vault: a backup's name is at most 256 bytes of UTF-8 with no control characters")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	res := &BackupResult{}
	var entries []Entry
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == "." {
			return nil
		}
		if why := skippable(p, d.Type()); why != "" {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%q: %s", p, why))
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		e := Entry{Path: p, Dir: d.IsDir(), Mode: uint32(info.Mode().Perm())}
		entries = append(entries, e)
		return ctx.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("vault: reading %s: %w", dir, err)
	}
	sortEntries(entries)
	if len(entries) > maxEntries-1 {
		return nil, errors.New("vault: too many files for one backup")
	}

	var id chain.BackupID
	var dataKey [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(dataKey[:]); err != nil {
		return nil, err
	}
	res.ID = id
	objects := []chain.Object{{}} // the tree's place, filled in last
	for i := range entries {
		e := &entries[i]
		if e.Dir {
			res.Dirs++
			continue
		}
		index := uint32(len(objects))
		obj, plain, hash, err := v.putFile(ctx, root, e.Path, dataKey[:], st.Vault, id, index, o.TempDir)
		if err != nil {
			return nil, fmt.Errorf("vault: %s: %w", e.Path, err)
		}
		e.Size, e.Hash, e.Object = uint64(plain), hash, index
		objects = append(objects, obj)
		res.Files++
		res.Bytes += plain
		res.Stored += int64(obj.Size)
		if o.Progress != nil {
			o.Progress(e.Path, plain)
		}
	}
	tree := &Tree{Entries: entries}
	tobj, err := v.putBytes(ctx, tree.Encode(), dataKey[:], st.Vault, id, 0)
	if err != nil {
		return nil, fmt.Errorf("vault: the file tree: %w", err)
	}
	objects[0] = tobj
	res.Stored += int64(tobj.Size)

	st, err = v.appendRecord(ctx, st, o.SignerCert, o.Signer, func(st *chain.State) (chain.Kind, []byte, error) {
		m := &chain.Manifest{ID: id, Name: o.Name, AEAD: suite.AES256GCMStream, Objects: objects}
		if o.Lock > 0 {
			m.LockUntil = max(v.now().Unix(), st.HeadTime) + int64(o.Lock/time.Second)
		}
		for _, c := range st.Recipients {
			pub, err := c.RecipientKey()
			if err != nil {
				return 0, nil, err
			}
			w, err := kem.Wrap(pub, wrapInfo(st.Vault, id, c.Serial), dataKey[:])
			if err != nil {
				return 0, nil, err
			}
			m.Wraps = append(m.Wraps, chain.Wrap{Recipient: c.Serial, Wrapped: w})
		}
		return chain.Backup, m.Encode(), nil
	})
	if err != nil {
		return nil, err
	}
	res.Seq = st.Head.Seq
	return res, nil
}

// putFile encrypts one file to a temporary file while hashing it, then uploads
// it. It returns the object, and the file's size and SHA-256.
func (v *Vault) putFile(ctx context.Context, root *os.Root, path string, dataKey []byte, vault chain.VaultID,
	id chain.BackupID, index uint32, tmpDir string) (chain.Object, int64, [32]byte, error) {
	var zero [32]byte
	src, err := root.Open(path)
	if err != nil {
		return chain.Object{}, 0, zero, err
	}
	defer src.Close()
	if info, err := src.Stat(); err != nil || !info.Mode().IsRegular() {
		return chain.Object{}, 0, zero, errors.New("not a regular file any more")
	}
	key, err := objectKey(dataKey, index)
	if err != nil {
		return chain.Object{}, 0, zero, err
	}
	tmp, err := os.CreateTemp(tmpDir, "krypt-*")
	if err != nil {
		return chain.Object{}, 0, zero, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	plainSum, cipherSum := sha256.New(), sha256.New()
	var plain int64
	w, err := stream.NewWriter(io.MultiWriter(tmp, cipherSum), key, objectBind(vault, id, index))
	if err != nil {
		return chain.Object{}, 0, zero, err
	}
	if _, err := io.Copy(w, io.TeeReader(&ctxReader{ctx, src}, io.MultiWriter(plainSum, countWriter{&plain}))); err != nil {
		return chain.Object{}, 0, zero, err
	}
	if err := w.Close(); err != nil {
		return chain.Object{}, 0, zero, err
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return chain.Object{}, 0, zero, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return chain.Object{}, 0, zero, err
	}
	var obj chain.Object
	copy(obj.Hash[:], cipherSum.Sum(nil))
	obj.Size = uint64(size)
	if err := v.Store.PutObject(ctx, store.Hash(obj.Hash), size, tmp); err != nil {
		return chain.Object{}, 0, zero, err
	}
	return obj, plain, [32]byte(plainSum.Sum(nil)), nil
}

// putBytes encrypts and uploads a small object held in memory.
func (v *Vault) putBytes(ctx context.Context, data, dataKey []byte, vault chain.VaultID, id chain.BackupID, index uint32) (chain.Object, error) {
	key, err := objectKey(dataKey, index)
	if err != nil {
		return chain.Object{}, err
	}
	var buf bytes.Buffer
	if err := stream.Seal(&buf, bytes.NewReader(data), key, objectBind(vault, id, index)); err != nil {
		return chain.Object{}, err
	}
	sum := sha256.Sum256(buf.Bytes())
	if err := v.Store.PutObject(ctx, store.Hash(sum), int64(buf.Len()), bytes.NewReader(buf.Bytes())); err != nil {
		return chain.Object{}, err
	}
	return chain.Object{Hash: sum, Size: uint64(buf.Len())}, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

type countWriter struct{ n *int64 }

func (c countWriter) Write(p []byte) (int, error) { *c.n += int64(len(p)); return len(p), nil }
