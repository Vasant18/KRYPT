package vault

import (
	"context"
	"testing"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/store"
)

type recordingFreer struct{ freed []store.Hash }

func (r *recordingFreer) Free(_ context.Context, h store.Hash) error {
	r.freed = append(r.freed, h)
	return nil
}

// Objects a live backup lists are not freed, even if a deleted one lists them.
func TestFreeObjectsKeepsWhatALiveBackupLists(t *testing.T) {
	shared := chain.Object{Hash: [32]byte{1}, Size: 5}
	own := chain.Object{Hash: [32]byte{2}, Size: 5}
	st := chain.NewState(fixture.New(t).Options())
	st.Backups[chain.BackupID{1}] = &chain.BackupEntry{Manifest: &chain.Manifest{Objects: []chain.Object{shared, own}}, Deleted: true}
	st.Backups[chain.BackupID{2}] = &chain.BackupEntry{Manifest: &chain.Manifest{Objects: []chain.Object{shared}}}
	f := &recordingFreer{}
	n, err := freeObjects(ctx, f, st, []chain.Object{shared, own})
	if err != nil || n != 1 || len(f.freed) != 1 || f.freed[0] != store.Hash(own.Hash) {
		t.Fatalf("freed %d %v: %v", n, f.freed, err)
	}
}
