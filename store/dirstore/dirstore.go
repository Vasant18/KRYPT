// Package dirstore keeps a vault in a directory: objects under objects/, one
// file per record under records/. It is the store for tests and air-gapped
// copies, and the server's own storage.
package dirstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/store"
)

// maxObject is the longest object a store takes: a file of 16 TiB.
const maxObject = 16 << 40

// Store is a directory.
type Store struct{ dir string }

var _ store.Store = (*Store)(nil)
var _ store.Freer = (*Store)(nil)

// Open opens the vault directory, creating it if need be. Stale temporary
// files from an interrupted run are removed.
func Open(dir string) (*Store, error) {
	for _, d := range []string{"objects", "records", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir}
	if ents, err := os.ReadDir(filepath.Join(dir, "tmp")); err == nil {
		for _, e := range ents {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
				os.Remove(filepath.Join(dir, "tmp", e.Name()))
			}
		}
	}
	return s, nil
}

func (s *Store) objectPath(h store.Hash) string {
	x := hex.EncodeToString(h[:])
	return filepath.Join(s.dir, "objects", x[:2], x[2:])
}

func recordName(seq uint64) string { return fmt.Sprintf("%016d.rec", seq) }

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *Store) temp() (*os.File, error) {
	var n [8]byte
	rand.Read(n[:])
	return os.OpenFile(filepath.Join(s.dir, "tmp", hex.EncodeToString(n[:])), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func (s *Store) PutObject(ctx context.Context, h store.Hash, size int64, r io.Reader) error {
	if size < 0 || size > maxObject {
		return fmt.Errorf("%w: an object of %d bytes", store.ErrRefused, size)
	}
	if _, ok, _ := s.HasObject(ctx, h); ok {
		return nil
	}
	f, err := s.temp()
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(&ctxReader{ctx, r}, size+1))
	if err != nil {
		f.Close()
		return err
	}
	if n != size || [32]byte(sum.Sum(nil)) != h {
		f.Close()
		return store.ErrHash
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	dst := s.objectPath(h)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), dst); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dst))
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

func (s *Store) HasObject(_ context.Context, h store.Hash) (int64, bool, error) {
	info, err := os.Stat(s.objectPath(h))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return info.Size(), true, nil
}

func (s *Store) GetObject(_ context.Context, h store.Hash) (io.ReadCloser, int64, error) {
	f, err := os.Open(s.objectPath(h))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, store.ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

// Free removes an object. Freeing one that is not there is not an error.
func (s *Store) Free(_ context.Context, h store.Hash) error {
	if err := os.Remove(s.objectPath(h)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// names lists the record file names in order.
func (s *Store) names() ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(s.dir, "records"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".rec") && e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

func seqOf(name string) (uint64, bool) {
	n, err := strconv.ParseUint(strings.TrimSuffix(name, ".rec"), 10, 64)
	return n, err == nil && name == recordName(n)
}

func (s *Store) read(seq uint64) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, "records", recordName(seq)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(b) > chain.MaxRecord {
		return nil, errors.New("dirstore: a record file is too long")
	}
	return b, nil
}

func (s *Store) Head(context.Context) (uint64, [32]byte, error) {
	names, err := s.names()
	if err != nil || len(names) == 0 {
		return 0, [32]byte{}, err
	}
	seq, ok := seqOf(names[len(names)-1])
	if !ok {
		return 0, [32]byte{}, fmt.Errorf("dirstore: odd record file name %q", names[len(names)-1])
	}
	b, err := s.read(seq)
	if err != nil {
		return 0, [32]byte{}, err
	}
	r, err := chain.ParseRecord(b)
	if err != nil {
		return 0, [32]byte{}, err
	}
	return seq, r.Hash(), nil
}

// Append adds a record: the file is made whole, then linked under its name,
// which fails if the name is taken, so two writers cannot both win a number.
func (s *Store) Append(ctx context.Context, raw []byte) error {
	rec, err := chain.ParseRecord(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", store.ErrRefused, err)
	}
	seq, hash, err := s.Head(ctx)
	if err != nil {
		return err
	}
	if rec.Seq != seq+1 || rec.Prev != chain.Hash(hash) {
		return store.ErrConflict
	}
	f, err := s.temp()
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	dst := filepath.Join(s.dir, "records", recordName(rec.Seq))
	if err := os.Link(f.Name(), dst); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return store.ErrConflict
		}
		return err
	}
	return syncDir(filepath.Join(s.dir, "records"))
}

func (s *Store) Records(_ context.Context, from uint64) ([][]byte, error) {
	names, err := s.names()
	if err != nil {
		return nil, err
	}
	if from == 0 {
		from = 1
	}
	var out [][]byte
	for _, n := range names {
		seq, ok := seqOf(n)
		if !ok {
			return nil, fmt.Errorf("dirstore: odd record file name %q", n)
		}
		if seq < from {
			continue
		}
		if want := from + uint64(len(out)); seq != want {
			return nil, fmt.Errorf("dirstore: record %d is missing", want)
		}
		b, err := s.read(seq)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
