package vault

import (
	"path/filepath"
	"testing"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
)

// What one root revoked says nothing about another root's vaults. A client
// that uses two roots must not let the first revoke the second's certificates.
func TestAnotherRootsRevocationsDoNotApply(t *testing.T) {
	a, b := newVault(t), newVault(t)
	src := filepath.Join(b.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	b.backup(t, src, 0)
	b.backup(t, src, 0)

	// Root A signs a list that names B's signer, and A's client remembers it.
	l, err := cert.NewList(a.Env.Root, 1, a.Env.Now, []cert.Entry{{Serial: b.SignerCert.Serial, Reason: cert.Compromised, From: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.V.Memory.Update(a.Env.Vault, chain.Head{}, a.Env.Root.Public(), []*cert.List{l}); err != nil {
		t.Fatal(err)
	}
	// The same state file serves a client of B's vault, under B's root.
	bc := &Vault{Store: b.Store, Root: b.Env.Root.Public(), ID: b.Env.Vault, Location: "b-store", Memory: a.V.Memory, Now: b.V.Now}
	st, err := bc.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Untrusted) != 0 || len(st.Backups) != 2 {
		t.Fatalf("another root's list revoked this vault's signer: untrusted %v, backups %d", st.Untrusted, len(st.Backups))
	}
}

// Root A's own revocation holds for A's vault when the store hides it, and
// leaves B's alone, from one state file.
func TestEachRootsRevocationsHoldForItsOwnVaults(t *testing.T) {
	a, b := newVault(t), newVault(t)
	for _, v := range []*tv{a, b} {
		src := filepath.Join(v.Dir, "src")
		writeTree(t, src, sampleFiles()[:1])
		v.backup(t, src, 0)
		v.backup(t, src, 0)
	}
	mem := a.V.Memory
	// Each root revokes its own vault's signer from record 3.
	for _, v := range []*tv{a, b} {
		l, _ := cert.NewList(v.Env.Root, 1, v.Env.Now, []cert.Entry{{Serial: v.SignerCert.Serial, Reason: cert.Compromised, From: 3}})
		if err := mem.Update(v.Env.Vault, chain.Head{}, v.Env.Root.Public(), []*cert.List{l}); err != nil {
			t.Fatal(err)
		}
	}
	// Only A's vault is opened through A's client, the store serving it as if
	// no revocation had ever been published.
	st, err := a.V.Open(ctx)
	if err != nil || len(st.Untrusted) != 1 || st.Untrusted[0].Seq != 3 {
		t.Fatalf("A's own revocation: %v %v", err, st.Untrusted)
	}
	bc := &Vault{Store: b.Store, Root: b.Env.Root.Public(), ID: b.Env.Vault, Location: "b-store", Memory: mem, Now: b.V.Now}
	st, err = bc.Open(ctx)
	if err != nil || len(st.Untrusted) != 1 || st.Untrusted[0].Seq != 3 {
		t.Fatalf("B's own revocation: %v %v", err, st.Untrusted)
	}
	if got := mem.Revocations(a.Env.Root.Public()); len(got) != 1 || got[b.SignerCert.Serial] != (cert.Entry{}) {
		t.Fatalf("A's set holds B's entries: %v", got)
	}
}

func TestARootThatChangedStartsFromNothing(t *testing.T) {
	a, other := newVault(t), newVault(t)
	l, _ := cert.NewList(a.Env.Root, 1, a.Env.Now, []cert.Entry{{Serial: fakeSerial(1), Reason: cert.Retired, From: 5}})
	if err := a.V.Memory.Update(a.Env.Vault, chain.Head{}, a.Env.Root.Public(), []*cert.List{l}); err != nil {
		t.Fatal(err)
	}
	if got := a.V.Memory.Revocations(other.Env.Root.Public()); len(got) != 0 {
		t.Fatalf("a different root inherits %d entries", len(got))
	}
	if got := a.V.Memory.Revocations(a.Env.Root.Public()); len(got) != 1 {
		t.Fatalf("the root's own entries: %d", len(got))
	}
	if a.V.Memory.Revocations(nil) != nil {
		t.Error("no root, some entries")
	}
}

// A list is remembered under the root that signed it, and no other.
func TestAListFromAnotherRootIsNotRemembered(t *testing.T) {
	a, b := newVault(t), newVault(t)
	l, _ := cert.NewList(a.Env.Root, 1, a.Env.Now, []cert.Entry{{Serial: fakeSerial(1), Reason: cert.Retired, From: 5}})
	if err := a.V.Memory.Update(a.Env.Vault, chain.Head{}, b.Env.Root.Public(), []*cert.List{l}); err == nil {
		t.Fatal("a list is remembered under a root that did not sign it")
	}
	if err := a.V.Memory.Fits(b.Env.Root.Public(), []*cert.List{l}); err == nil {
		t.Fatal("a list from another root fits")
	}
	if got := a.V.Memory.Revocations(b.Env.Root.Public()); len(got) != 0 {
		t.Fatal("the refused list left entries behind")
	}
}

func TestTheCapCountsEveryRoot(t *testing.T) {
	a, b := newVault(t), newVault(t)
	mem := a.V.Memory
	mem.max = 3
	mk := func(v *tv, n uint64, ids ...int) *cert.List {
		var es []cert.Entry
		for _, i := range ids {
			es = append(es, cert.Entry{Serial: fakeSerial(i), Reason: cert.Retired, From: 5})
		}
		l, err := cert.NewList(v.Env.Root, n, v.Env.Now, es)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if err := mem.Update(a.Env.Vault, chain.Head{}, a.Env.Root.Public(), []*cert.List{mk(a, 1, 1, 2)}); err != nil {
		t.Fatal(err)
	}
	// The same serials under another root are other entries.
	if err := mem.Update(b.Env.Vault, chain.Head{}, b.Env.Root.Public(), []*cert.List{mk(b, 1, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := mem.Update(b.Env.Vault, chain.Head{}, b.Env.Root.Public(), []*cert.List{mk(b, 2, 2)}); err == nil {
		t.Fatal("a fourth entry fits a memory of three")
	}
}

func TestPerRootEntriesPersist(t *testing.T) {
	a, b := newVault(t), newVault(t)
	path := filepath.Join(a.Dir, "roots.json")
	mem, _ := OpenMemory(path)
	la, _ := cert.NewList(a.Env.Root, 7, a.Env.Now, []cert.Entry{{Serial: fakeSerial(1), Reason: cert.Compromised, From: 4}})
	lb, _ := cert.NewList(b.Env.Root, 2, b.Env.Now, []cert.Entry{{Serial: fakeSerial(1), Reason: cert.Retired, From: 9}})
	mem.Update(a.Env.Vault, chain.Head{}, a.Env.Root.Public(), []*cert.List{la})
	mem.Update(b.Env.Vault, chain.Head{}, b.Env.Root.Public(), []*cert.List{lb})
	old, _ := cert.NewList(a.Env.Root, 3, a.Env.Now, []cert.Entry{{Serial: fakeSerial(2), Reason: cert.Retired, From: 1}})
	mem.Update(a.Env.Vault, chain.Head{}, a.Env.Root.Public(), []*cert.List{old})

	again, err := OpenMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	ea := again.Revocations(a.Env.Root.Public())[fakeSerial(1)]
	eb := again.Revocations(b.Env.Root.Public())[fakeSerial(1)]
	if ea.Reason != cert.Compromised || ea.From != 4 || eb.Reason != cert.Retired || eb.From != 9 {
		t.Fatalf("after a reload: A %+v, B %+v", ea, eb)
	}
	if n := again.ListNumber(a.Env.Root.Public()); n != 7 {
		t.Fatalf("highest list number for A: %d, want 7", n)
	}
	if n := again.ListNumber(b.Env.Root.Public()); n != 2 {
		t.Fatalf("highest list number for B: %d, want 2", n)
	}
	if again.ListNumber(nil) != 0 {
		t.Error("a list number for no root")
	}
	// An entry with a root that is not a key ID, or a list number of 0.
	writeFile(t, path, `{"vaults":{},"revoked":[{"root":"nope","serial":"`+fakeSerial(1).String()+`","reason":"retired","from":1}]}`)
	if _, err := OpenMemory(path); err == nil {
		t.Error("a revocation under a bad root ID is accepted")
	}
	writeFile(t, path, `{"vaults":{},"list_numbers":{"`+a.Env.Root.Public().ID().String()+`":0}}`)
	if _, err := OpenMemory(path); err == nil {
		t.Error("a list number of 0 is accepted")
	}
	writeFile(t, path, `{"vaults":{},"list_numbers":{"zz":4}}`)
	if _, err := OpenMemory(path); err == nil {
		t.Error("a list number under a bad root ID is accepted")
	}
}
