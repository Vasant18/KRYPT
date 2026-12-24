package vault

import (
	"errors"
	"path/filepath"
	"testing"
)

// A store that serves a different vault, with a clean history of its own,
// must not slip past the remembered head by being a vault the client has never
// seen.
func TestAnotherVaultAtTheSameStoreIsRefused(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	other := newVaultLike(t, v) // the same root and signer, another vault ID

	// 1. A client that was told which vault to expect.
	told := &Vault{Store: other.Store, Root: v.Env.Root.Public(), ID: v.Env.Vault, Now: v.V.Now}
	if _, err := told.Open(ctx); !errors.Is(err, ErrWrongVault) {
		t.Errorf("a client told the vault ID: %v", err)
	}

	// 2. A client that learned the vault by first use, and kept a binding.
	mem, _ := OpenMemory(filepath.Join(v.Dir, "bound.json"))
	bound := &Vault{Store: v.Store, Root: v.Env.Root.Public(), Location: "https://store.example/v1", FirstUse: true, Memory: mem, Now: v.V.Now}
	if _, err := bound.Open(ctx); err != nil {
		t.Fatal(err)
	}
	bound.Store = other.Store
	if _, err := bound.Open(ctx); !errors.Is(err, ErrWrongVault) {
		t.Errorf("a bound location now serving another vault: %v", err)
	}
	// Even with first use allowed again: the binding stands.
	if _, err := bound.Open(ctx); !errors.Is(err, ErrWrongVault) {
		t.Errorf("first use does not override a binding: %v", err)
	}
}

func TestFirstUseIsExplicit(t *testing.T) {
	v := newVault(t)
	mem, _ := OpenMemory(filepath.Join(v.Dir, "fresh.json"))
	fresh := &Vault{Store: v.Store, Root: v.Env.Root.Public(), Location: "loc", Memory: mem, Now: v.V.Now}
	if _, err := fresh.Open(ctx); !errors.Is(err, ErrUnknownVault) {
		t.Fatalf("a first connection with no ID and no allowance: %v", err)
	}
	fresh.FirstUse = true
	if _, err := fresh.Open(ctx); err != nil {
		t.Fatalf("with first use allowed: %v", err)
	}
	// Next time it needs neither.
	fresh.FirstUse = false
	if _, err := fresh.Open(ctx); err != nil {
		t.Fatalf("a bound location: %v", err)
	}
	// No memory and no ID: nothing to bind to, so it is first use every time.
	loose := &Vault{Store: v.Store, Root: v.Env.Root.Public(), Now: v.V.Now}
	if _, err := loose.Open(ctx); !errors.Is(err, ErrUnknownVault) {
		t.Fatalf("no ID, no memory: %v", err)
	}
}

func TestTheBindingSurvivesARestart(t *testing.T) {
	v := newVault(t)
	path := filepath.Join(v.Dir, "persist.json")
	mem, _ := OpenMemory(path)
	c := &Vault{Store: v.Store, Root: v.Env.Root.Public(), Location: "loc", FirstUse: true, Memory: mem, Now: v.V.Now}
	if _, err := c.Open(ctx); err != nil {
		t.Fatal(err)
	}
	again, err := OpenMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	id, ok, err := again.Binding("loc")
	if err != nil || !ok || id != v.Env.Vault {
		t.Fatalf("binding after a restart: %v %v %v", id, ok, err)
	}
	if err := again.Bind("loc", [16]byte{9}); err == nil {
		t.Error("a bound location is rebound to another vault")
	}
	if err := again.Bind("loc", v.Env.Vault); err != nil {
		t.Errorf("binding the same vault again: %v", err)
	}
	// A binding on its own, with nothing else to save, is written.
	if err := again.Bind("second", v.Env.Vault); err != nil {
		t.Fatal(err)
	}
	third, _ := OpenMemory(path)
	if _, ok, _ := third.Binding("second"); !ok {
		t.Error("a binding made on its own is not written to the file")
	}
}

func TestInitBindsItsLocation(t *testing.T) {
	v := newVault(t)
	id, ok, err := v.V.Memory.Binding("test-store")
	if err != nil || !ok || id != v.Env.Vault {
		t.Fatalf("binding after init: %v %v %v", id, ok, err)
	}
}

func TestADamagedBindingIsAnError(t *testing.T) {
	v := newVault(t)
	path := filepath.Join(v.Dir, "bad.json")
	writeFile(t, path, `{"vaults":{},"locations":{"loc":"not-a-vault-id"}}`)
	mem, err := OpenMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := mem.Binding("loc"); err == nil {
		t.Error("a binding that is not a vault ID is accepted")
	}
	c := &Vault{Store: v.Store, Root: v.Env.Root.Public(), Location: "loc", FirstUse: true, Memory: mem, Now: v.V.Now}
	if _, err := c.Open(ctx); err == nil {
		t.Error("a vault opens against a damaged binding")
	}
}
