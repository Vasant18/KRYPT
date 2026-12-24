package server

import (
	"context"
	"testing"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/store/dirstore"
)

func TestFreeKeepsWhatALiveBackupLists(t *testing.T) {
	ds, err := dirstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	put := func(b []byte) chain.Object {
		var h store.Hash = sha256Of(b)
		if err := ds.PutObject(ctx, h, int64(len(b)), bytesReader(b)); err != nil {
			t.Fatal(err)
		}
		return chain.Object{Hash: h, Size: uint64(len(b))}
	}
	shared, own := put([]byte("shared")), put([]byte("only the deleted one's"))
	st := chain.NewState(fixture.New(t).Options())
	st.Backups[chain.BackupID{1}] = &chain.BackupEntry{Manifest: &chain.Manifest{Objects: []chain.Object{shared, own}}, Deleted: true}
	st.Backups[chain.BackupID{2}] = &chain.BackupEntry{Manifest: &chain.Manifest{Objects: []chain.Object{shared}}}
	v := &vaultState{store: ds, state: st}
	if err := v.free(ctx, []chain.Object{shared, own}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ds.HasObject(ctx, store.Hash(shared.Hash)); !ok {
		t.Error("an object a live backup lists was freed")
	}
	if _, ok, _ := ds.HasObject(ctx, store.Hash(own.Hash)); ok {
		t.Error("an object nothing lists was kept")
	}
	_ = time.Second
}
