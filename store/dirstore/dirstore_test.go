package dirstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/store"
)

var ctx = context.Background()

func open(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func put(t *testing.T, s *Store, data []byte) store.Hash {
	t.Helper()
	h := store.Hash(sha256.Sum256(data))
	if err := s.PutObject(ctx, h, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestObjects(t *testing.T) {
	s, dir := open(t)
	data := []byte("ciphertext, as far as the store knows")
	h := put(t, s, data)
	size, ok, err := s.HasObject(ctx, h)
	if err != nil || !ok || size != int64(len(data)) {
		t.Fatalf("has: %d %v %v", size, ok, err)
	}
	r, n, err := s.GetObject(ctx, h)
	if err != nil || n != int64(len(data)) {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	r.Close()
	if !bytes.Equal(got, data) {
		t.Fatal("an object does not read back")
	}
	if put(t, s, data) != h {
		t.Fatal("putting an object twice changes its name")
	}
	if _, ok, _ := s.HasObject(ctx, store.Hash{1}); ok {
		t.Error("an absent object is present")
	}
	if _, _, err := s.GetObject(ctx, store.Hash{1}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("got %v, want ErrNotFound", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "tmp")); len(left) != 0 {
		t.Errorf("%d temporary files left behind", len(left))
	}
}

func TestPutRefusesBytesThatDoNotMatch(t *testing.T) {
	s, dir := open(t)
	data := []byte("some bytes")
	h := store.Hash(sha256.Sum256(data))
	cases := map[string]struct {
		size int64
		body []byte
	}{
		"other bytes":    {int64(len(data)), []byte("other byte")},
		"too short":      {int64(len(data)), data[:5]},
		"too long":       {int64(len(data)), append(bytes.Clone(data), 'x')},
		"size too big":   {int64(len(data)) + 1, data},
		"size too small": {int64(len(data)) - 1, data},
	}
	for name, c := range cases {
		if err := s.PutObject(ctx, h, c.size, bytes.NewReader(c.body)); !errors.Is(err, store.ErrHash) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := s.PutObject(ctx, h, -1, bytes.NewReader(data)); err == nil {
		t.Error("a negative size is accepted")
	}
	if _, ok, _ := s.HasObject(ctx, h); ok {
		t.Fatal("an object that failed is present")
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "tmp")); len(left) != 0 {
		t.Errorf("%d temporary files left behind", len(left))
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

// A body longer than the size it was declared with is cut off, not stored.
func TestPutDoesNotReadPastTheDeclaredSize(t *testing.T) {
	s, dir := open(t)
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.PutObject(c, store.Hash{9}, 10, endless{}); !errors.Is(err, store.ErrHash) {
		t.Fatalf("got %v, want ErrHash", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "tmp")); len(left) != 0 {
		t.Errorf("%d temporary files left behind", len(left))
	}
}

func TestPutStopsOnACancelledContext(t *testing.T) {
	s, _ := open(t)
	c, cancel := context.WithCancel(ctx)
	cancel()
	data := []byte("x")
	if err := s.PutObject(c, store.Hash(sha256.Sum256(data)), 1, bytes.NewReader(data)); err == nil {
		t.Fatal("a cancelled put succeeds")
	}
}

func TestFree(t *testing.T) {
	s, _ := open(t)
	h := put(t, s, []byte("gone soon"))
	if err := s.Free(ctx, h); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.HasObject(ctx, h); ok {
		t.Fatal("a freed object is present")
	}
	if err := s.Free(ctx, h); err != nil {
		t.Fatalf("freeing an absent object: %v", err)
	}
}

func chainOf(t *testing.T, n int) [][]byte {
	t.Helper()
	e := fixture.New(t)
	e.Genesis()
	for range n - 1 {
		e.Wait(time.Minute)
		e.Backup("b", 0)
	}
	return e.Records
}

func TestRecords(t *testing.T) {
	s, _ := open(t)
	recs := chainOf(t, 4)
	if seq, _, err := s.Head(ctx); err != nil || seq != 0 {
		t.Fatalf("empty head: %d %v", seq, err)
	}
	for _, r := range recs {
		if err := s.Append(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	seq, hash, err := s.Head(ctx)
	last, _ := chain.ParseRecord(recs[3])
	if err != nil || seq != 4 || chain.Hash(hash) != last.Hash() {
		t.Fatalf("head %d %x %v", seq, hash, err)
	}
	all, err := s.Records(ctx, 0)
	if err != nil || len(all) != 4 || !bytes.Equal(all[2], recs[2]) {
		t.Fatalf("records: %d %v", len(all), err)
	}
	from3, err := s.Records(ctx, 3)
	if err != nil || len(from3) != 2 || !bytes.Equal(from3[0], recs[2]) {
		t.Fatalf("records from 3: %d %v", len(from3), err)
	}
	if none, err := s.Records(ctx, 9); err != nil || len(none) != 0 {
		t.Fatalf("records from 9: %d %v", len(none), err)
	}
}

func TestAppendRefusals(t *testing.T) {
	s, _ := open(t)
	recs := chainOf(t, 3)
	if err := s.Append(ctx, recs[1]); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a second record first: %v", err)
	}
	if err := s.Append(ctx, recs[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, recs[0]); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a record twice: %v", err)
	}
	if err := s.Append(ctx, recs[2]); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a gap: %v", err)
	}
	// Right number, wrong previous hash: another chain's second record.
	other := chainOf(t, 2)
	if err := s.Append(ctx, other[1]); !errors.Is(err, store.ErrConflict) {
		t.Errorf("another chain's record: %v", err)
	}
	if err := s.Append(ctx, []byte("not a record")); !errors.Is(err, store.ErrRefused) {
		t.Errorf("junk: %v", err)
	}
	if seq, _, _ := s.Head(ctx); seq != 1 {
		t.Errorf("head moved to %d", seq)
	}
}

// Of many writers racing for one number, exactly one wins.
func TestRacingAppendsHaveOneWinner(t *testing.T) {
	s, _ := open(t)
	e := fixture.New(t)
	g := e.Genesis()
	if err := s.Append(ctx, g); err != nil {
		t.Fatal(err)
	}
	// Eight different second records, all valid successors.
	var cands [][]byte
	for i := range 8 {
		e2 := *e
		e2.Records = nil
		e2.Wait(time.Duration(i+1) * time.Second)
		cands = append(cands, e2.Backup2(t, "racer"))
	}
	var wg sync.WaitGroup
	results := make([]error, len(cands))
	for i, c := range cands {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = s.Append(ctx, c)
		}()
	}
	wg.Wait()
	wins := 0
	for _, err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, store.ErrConflict) {
			t.Errorf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d writers won", wins)
	}
	if seq, _, _ := s.Head(ctx); seq != 2 {
		t.Fatalf("head %d", seq)
	}
}

func TestOddFilesAreNotRecords(t *testing.T) {
	s, dir := open(t)
	recs := chainOf(t, 2)
	s.Append(ctx, recs[0])
	os.WriteFile(filepath.Join(dir, "records", "notes.txt"), []byte("hi"), 0o600)
	os.WriteFile(filepath.Join(dir, "records", "7.rec"), []byte("hi"), 0o600)
	if _, err := s.Records(ctx, 0); err == nil {
		t.Error("a record file with an odd name is accepted")
	}
	os.Remove(filepath.Join(dir, "records", "7.rec"))
	if all, err := s.Records(ctx, 0); err != nil || len(all) != 1 {
		t.Errorf("other files are not ignored: %d %v", len(all), err)
	}
}

func TestMissingRecordIsAnError(t *testing.T) {
	s, dir := open(t)
	for _, r := range chainOf(t, 3) {
		s.Append(ctx, r)
	}
	os.Remove(filepath.Join(dir, "records", recordName(2)))
	if _, err := s.Records(ctx, 0); err == nil {
		t.Fatal("a missing record in the middle is not noticed")
	}
}

func TestStaleTempFilesAreRemovedOnOpen(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	_ = s
	old := filepath.Join(dir, "tmp", "stale")
	fresh := filepath.Join(dir, "tmp", "fresh")
	os.WriteFile(old, []byte("x"), 0o600)
	os.WriteFile(fresh, []byte("x"), 0o600)
	os.Chtimes(old, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("a stale temporary file is kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a fresh temporary file, perhaps another writer's, is removed")
	}
}

func TestPermissions(t *testing.T) {
	s, dir := open(t)
	h := put(t, s, []byte("secret-ish"))
	info, _ := os.Stat(s.objectPath(h))
	if info.Mode().Perm() != 0o600 {
		t.Errorf("object mode %v", info.Mode())
	}
	if info, _ := os.Stat(filepath.Join(dir, "objects")); info.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", info.Mode())
	}
}
