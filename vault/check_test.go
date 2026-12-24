package vault

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
)

func TestCheckObjects(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"a", randBytes(100000), 0o600}, {"b", []byte("small"), 0o600}})
	gone := v.backup(t, src, 0)
	v.backup(t, src, 0)
	st, _ := v.V.Open(ctx)
	for _, deep := range []bool{false, true} {
		res := v.V.CheckObjects(ctx, st, deep)
		if res.Objects != 6 || len(res.Problems) != 0 || res.Bytes == 0 {
			t.Fatalf("deep=%v: %+v", deep, res)
		}
	}
	objs := st.Backups[st.Order[1]].Manifest.Objects
	p := objectPathOf(v.Dir, objs[1].Hash)
	orig, _ := os.ReadFile(p)

	// A flipped byte: the size is right, so only a deep check sees it.
	os.WriteFile(p, flip(orig, len(orig)/2), 0o600)
	if res := v.V.CheckObjects(ctx, st, false); len(res.Problems) != 0 {
		t.Errorf("a shallow check finds a flipped byte: %v", res.Problems)
	}
	if res := v.V.CheckObjects(ctx, st, true); len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "hash") {
		t.Errorf("a deep check of a flipped byte: %v", res.Problems)
	}
	// A truncated object: either check sees it.
	os.WriteFile(p, orig[:len(orig)-1], 0o600)
	for _, deep := range []bool{false, true} {
		if res := v.V.CheckObjects(ctx, st, deep); len(res.Problems) != 1 {
			t.Errorf("deep=%v, a truncated object: %v", deep, res.Problems)
		}
	}
	// A missing one.
	os.Remove(p)
	for _, deep := range []bool{false, true} {
		res := v.V.CheckObjects(ctx, st, deep)
		if len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "missing") {
			t.Errorf("deep=%v, a missing object: %v", deep, res.Problems)
		}
	}
	// Deleted backups are not checked: their objects are meant to be gone.
	os.WriteFile(p, orig, 0o600)
	v.Wait(time.Minute)
	if _, err := v.V.Delete(ctx, []chain.BackupID{gone.ID}, v.signer()); err != nil {
		t.Fatal(err)
	}
	st, _ = v.V.Open(ctx)
	if res := v.V.CheckObjects(ctx, st, true); res.Objects != 3 || len(res.Problems) != 0 {
		t.Errorf("after a delete: %+v", res)
	}
}

func TestCheckObjectsListsAtMostSomeProblems(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	var files []file
	for i := range 130 {
		files = append(files, file{"f" + string(rune('a'+i%26)) + string(rune('a'+i/26)), []byte{byte(i)}, 0o600})
	}
	writeTree(t, src, files)
	v.backup(t, src, 0)
	for _, p := range objectNames(t, v.Dir) {
		os.Remove(p)
	}
	st, _ := v.V.Open(ctx)
	res := v.V.CheckObjects(ctx, st, false)
	if len(res.Problems) != maxProblems+1 || !strings.HasPrefix(res.Problems[maxProblems], "and ") {
		t.Fatalf("%d problems, last %q", len(res.Problems), res.Problems[len(res.Problems)-1])
	}
}

func TestCheckObjectsStopsWhenCancelled(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:2])
	v.backup(t, src, 0)
	st, _ := v.V.Open(ctx)
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	res := v.V.CheckObjects(stopped, st, false)
	if len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "stopped") || res.Objects != 0 {
		t.Fatalf("%+v", res)
	}
}
