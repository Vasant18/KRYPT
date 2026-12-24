package vault

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
)

// A signer who points a deletable backup at a locked backup's objects must not
// be able to delete the locked one's data by deleting the other.
func TestDeleteCannotReachALockedBackupsObjects(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:3])
	locked := v.backup(t, src, 24*time.Hour)
	st, _ := v.V.Open(ctx)
	lockedObjs := st.Backups[locked.ID].Manifest.Objects

	data := []byte("x")
	tree := (&Tree{Entries: []Entry{fileEntry("a", data, 1)}}).Encode()
	thief := v.forge(t, forged{tree: tree, files: [][]byte{data}, mutate: func(m *chain.Manifest) {
		m.Objects = append([]chain.Object(nil), lockedObjs...)
	}})

	v.Wait(time.Minute)
	// Whether or not the vault takes the delete, the locked data must survive.
	v.V.Delete(ctx, []chain.BackupID{thief}, v.signer())

	for _, o := range lockedObjs {
		if _, err := os.Stat(objectPathOf(v.Dir, o.Hash)); err != nil {
			t.Fatalf("a locked backup's object %x was freed: %v", o.Hash[:4], err)
		}
	}
	if _, err := v.restore(t, locked.ID, filepath.Join(v.Dir, "out")); err != nil {
		t.Fatalf("the locked backup no longer restores: %v", err)
	}
}

// A backup that lists an object another backup already lists is not trusted,
// whether the other one is live or deleted: honest clients never reuse one.
func TestAnObjectBelongsToOneBackup(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:2])
	a := v.backup(t, src, 0)
	st, _ := v.V.Open(ctx)
	objs := st.Backups[a.ID].Manifest.Objects

	data := []byte("x")
	tree := (&Tree{Entries: []Entry{fileEntry("a", data, 1)}}).Encode()
	share := func() chain.BackupID {
		return v.forge(t, forged{tree: tree, files: [][]byte{data}, mutate: func(m *chain.Manifest) {
			m.Objects = append([]chain.Object(nil), objs...)
		}})
	}
	b := share()
	if st, _ := v.V.Open(ctx); st.Backups[b] != nil || len(st.Untrusted) != 1 {
		t.Fatalf("a backup that shares objects with a live one is in the vault: untrusted %v", st.Untrusted)
	}
	// Even once the first is deleted, its hashes stay spoken for.
	v.Wait(time.Minute)
	if _, err := v.V.Delete(ctx, []chain.BackupID{a.ID}, v.signer()); err != nil {
		t.Fatal(err)
	}
	c := share()
	if st, _ := v.V.Open(ctx); st.Backups[c] != nil {
		t.Fatal("a backup reuses the hashes of a deleted one")
	}
}
