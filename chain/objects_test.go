package chain_test

import (
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
)

// No two backups list one object, live or deleted: a delete of one would
// otherwise take the other's data with it.
func TestAnObjectIsListedByOneBackupOnly(t *testing.T) {
	e, ms := vault(t)
	e.Wait(time.Minute)
	shared := e.Manifest("shares", 0, e.RecipCerts, 2)
	shared.Objects[1] = ms[0].Objects[1]
	e.Append(chain.Backup, shared.Encode())
	s := mustVerify(t, e)
	if len(s.Untrusted) != 1 || s.Backups[shared.ID] != nil {
		t.Fatalf("a backup sharing an object with a live one: untrusted %v", s.Untrusted)
	}
	// A deleted backup's hashes stay spoken for.
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{ms[0].ID}))
	e.Wait(time.Minute)
	again := e.Manifest("shares again", 0, e.RecipCerts, 2)
	again.Objects[1] = ms[0].Objects[1]
	e.Append(chain.Backup, again.Encode())
	s = mustVerify(t, e)
	if s.Backups[again.ID] != nil || len(s.Untrusted) != 2 {
		t.Fatalf("a backup reusing a deleted one's object: untrusted %v", s.Untrusted)
	}
	// Distinct objects are fine.
	e.Wait(time.Minute)
	e.Backup("fresh", 0)
	if s := mustVerify(t, e); len(s.Untrusted) != 2 {
		t.Fatalf("a backup with its own objects is untrusted: %v", s.Untrusted)
	}
}

func TestUnreferenced(t *testing.T) {
	e, ms := vault(t)
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{ms[0].ID}))
	s := mustVerify(t, e)
	if got := s.Unreferenced(ms[0].Objects); len(got) != len(ms[0].Objects) {
		t.Errorf("a deleted backup's objects: %d unreferenced of %d", len(got), len(ms[0].Objects))
	}
	if got := s.Unreferenced(ms[1].Objects); len(got) != 0 {
		t.Errorf("a live backup's objects are called unreferenced: %d", len(got))
	}
	mixed := append(append([]chain.Object(nil), ms[0].Objects[:1]...), ms[1].Objects[:1]...)
	if got := s.Unreferenced(mixed); len(got) != 1 || got[0] != ms[0].Objects[0] {
		t.Errorf("a mix: %v", got)
	}
	// Two live backups that do share one (the chain refuses this; the state is
	// built by hand) keep it.
	f := fixture.New(t)
	st := chain.NewState(f.Options())
	shared := chain.Object{Hash: [32]byte{1}, Size: 5}
	st.Backups[chain.BackupID{1}] = &chain.BackupEntry{Manifest: &chain.Manifest{Objects: []chain.Object{shared}}, Deleted: true}
	st.Backups[chain.BackupID{2}] = &chain.BackupEntry{Manifest: &chain.Manifest{Objects: []chain.Object{shared}}}
	if got := st.Unreferenced([]chain.Object{shared}); len(got) != 0 {
		t.Error("an object a live backup lists is freed")
	}
}
