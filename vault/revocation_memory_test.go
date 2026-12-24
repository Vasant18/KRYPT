package vault

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
)

func fakeSerial(i int) cert.Serial {
	var s cert.Serial
	s[0], s[1], s[2] = byte(i>>16), byte(i>>8), byte(i)
	s[15] = 0xee
	return s
}

// Whatever the root has revoked stays remembered, however many lists have
// gone by: the revocation that matters may be the last of hundreds.
func TestARevocationIsNotForgottenToMakeRoom(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	v.backup(t, src, 0)
	for i := 1; i <= 300; i++ {
		var entries []cert.Entry
		if i == 300 {
			entries = []cert.Entry{{Serial: v.SignerCert.Serial, Reason: cert.Compromised, From: 3}}
		} else {
			entries = []cert.Entry{{Serial: fakeSerial(i), Reason: cert.Retired, From: 1000}}
		}
		l, err := cert.NewList(v.Env.Root, uint64(i), v.Env.Now, entries)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.V.Memory.Update(v.Env.Vault, chain.Head{Seq: 1}, v.Env.Root.Public(), []*cert.List{l}); err != nil {
			t.Fatalf("list %d: %v", i, err)
		}
	}
	// The store serves the vault as it was before any revocation reached it.
	st, err := v.V.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Untrusted) != 1 || st.Untrusted[0].Seq != 3 || len(st.Backups) != 1 {
		t.Fatalf("the revocation from list 300 did not hold: untrusted %v, backups %d", st.Untrusted, len(st.Backups))
	}
	// And a new client process reading the same state file holds to it too.
	again, err := OpenMemory(v.Mem)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Revocations(v.Env.Root.Public()); len(got) != 300 {
		t.Fatalf("%d revocations after a reload, want 300", len(got))
	}
}

func TestTheStrictestEntryIsKept(t *testing.T) {
	v := newVault(t)
	s := fakeSerial(1)
	mk := func(n uint64, reason cert.Reason, from uint64) *cert.List {
		l, err := cert.NewList(v.Env.Root, n, v.Env.Now, []cert.Entry{{Serial: s, Reason: reason, From: from}})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, order := range [][]*cert.List{
		{mk(1, cert.Retired, 9), mk(2, cert.Compromised, 4)},
		{mk(2, cert.Compromised, 4), mk(1, cert.Retired, 9)},
	} {
		mem, _ := OpenMemory(filepath.Join(t.TempDir(), "m.json"))
		for _, l := range order {
			if err := mem.Update(v.Env.Vault, chain.Head{Seq: 1}, v.Env.Root.Public(), []*cert.List{l}); err != nil {
				t.Fatal(err)
			}
		}
		if e := mem.Revocations(v.Env.Root.Public())[s]; e.Reason != cert.Compromised || e.From != 4 {
			t.Fatalf("entry %+v, want compromised from 4", e)
		}
	}
}

// A memory that is full refuses; it does not forget.
func TestAFullMemoryRefusesRatherThanForgets(t *testing.T) {
	v := newVault(t)
	mem := v.V.Memory
	mem.max = 2
	mk := func(n uint64, ids ...int) *cert.List {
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
	if err := mem.Update(v.Env.Vault, chain.Head{Seq: 1}, v.Env.Root.Public(), []*cert.List{mk(1, 1, 2)}); err != nil {
		t.Fatal(err)
	}
	before := len(mem.Revocations(v.Env.Root.Public()))
	err := mem.Update(v.Env.Vault, chain.Head{Seq: 9}, v.Env.Root.Public(), []*cert.List{mk(2, 3)})
	if !errors.Is(err, ErrTooManyRevocations) {
		t.Fatalf("got %v", err)
	}
	if len(mem.Revocations(v.Env.Root.Public())) != before {
		t.Fatal("a refused update changed what is remembered")
	}
	if h, _ := mem.Head(v.Env.Vault); h == nil || h.Seq == 9 {
		t.Fatal("a refused update moved the remembered head")
	}
	// The same entries again need no room.
	if err := mem.Update(v.Env.Vault, chain.Head{Seq: 1}, v.Env.Root.Public(), []*cert.List{mk(3, 1, 2)}); err != nil {
		t.Fatalf("entries already remembered: %v", err)
	}
	// A stricter entry for one already remembered needs none either.
	if err := mem.Fits(v.Env.Root.Public(), []*cert.List{mk(4, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := mem.Fits(v.Env.Root.Public(), []*cert.List{mk(5, 3)}); !errors.Is(err, ErrTooManyRevocations) {
		t.Fatalf("Fits: %v", err)
	}
}

// The operation is refused before the record is appended, not after.
func TestARevocationThatCannotBeRememberedIsNotAppended(t *testing.T) {
	v := newVault(t)
	v.V.Memory.max = 1
	l, err := cert.NewList(v.Env.Root, 1, v.Env.Now, []cert.Entry{
		{Serial: fakeSerial(1), Reason: cert.Retired, From: 5}, {Serial: fakeSerial(2), Reason: cert.Retired, From: 5}})
	if err != nil {
		t.Fatal(err)
	}
	seq, _, _ := v.Store.Head(ctx)
	v.Wait(time.Minute)
	if err := v.V.Revoke(ctx, l, v.signer()); !errors.Is(err, ErrTooManyRevocations) {
		t.Fatalf("got %v", err)
	}
	if after, _, _ := v.Store.Head(ctx); after != seq {
		t.Fatalf("the record was appended anyway: head %d -> %d", seq, after)
	}
}

// A chain that carries more revocations than can be remembered is refused by
// the client that cannot account for them.
func TestOpeningAChainWithMoreRevocationsThanFitIsRefused(t *testing.T) {
	v := newVault(t)
	l, _ := cert.NewList(v.Env.Root, 1, v.Env.Now, []cert.Entry{
		{Serial: fakeSerial(1), Reason: cert.Retired, From: 5}, {Serial: fakeSerial(2), Reason: cert.Retired, From: 5}})
	v.Wait(time.Minute)
	if err := v.V.Revoke(ctx, l, v.signer()); err != nil {
		t.Fatal(err)
	}
	mem, _ := OpenMemory(filepath.Join(v.Dir, "small.json"))
	mem.max = 1
	small := &Vault{Store: v.Store, Root: v.Env.Root.Public(), ID: v.Env.Vault, Memory: mem, Now: v.V.Now}
	if _, err := small.Open(ctx); !errors.Is(err, ErrTooManyRevocations) {
		t.Fatalf("got %v", err)
	}
}

func TestRevocationsPersistInTheFile(t *testing.T) {
	v := newVault(t)
	path := filepath.Join(v.Dir, "r.json")
	mem, _ := OpenMemory(path)
	l, _ := cert.NewList(v.Env.Root, 1, v.Env.Now, []cert.Entry{{Serial: fakeSerial(7), Reason: cert.Compromised, From: 12}})
	if err := mem.Update(v.Env.Vault, chain.Head{Seq: 1}, v.Env.Root.Public(), []*cert.List{l}); err != nil {
		t.Fatal(err)
	}
	again, err := OpenMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	if e := again.Revocations(v.Env.Root.Public())[fakeSerial(7)]; e.Reason != cert.Compromised || e.From != 12 {
		t.Fatalf("entry after a reload: %+v", e)
	}
	writeFile(t, path, `{"vaults":{},"revoked":[{"serial":"zz","reason":"retired","from":1}]}`)
	if _, err := OpenMemory(path); err == nil {
		t.Error("a revocation with a bad serial is accepted")
	}
	writeFile(t, path, `{"vaults":{},"revoked":[{"serial":"`+fakeSerial(1).String()+`","reason":"maybe","from":1}]}`)
	if _, err := OpenMemory(path); err == nil {
		t.Error("a revocation with an unknown reason is accepted")
	}
	writeFile(t, path, `{"vaults":{},"revoked":[{"serial":"`+fakeSerial(1).String()+`","reason":"retired","from":0}]}`)
	if _, err := OpenMemory(path); err == nil {
		t.Error("a revocation from record 0 is accepted")
	}
}

func TestCarriedLists(t *testing.T) {
	v := newVault(t)
	l, _ := cert.NewList(v.Env.Root, 1, v.Env.Now, []cert.Entry{{Serial: fakeSerial(1), Reason: cert.Retired, From: 5}})
	_, c2 := v.NewSigner("two")
	cases := []struct {
		name string
		kind chain.Kind
		body []byte
		want int
	}{
		{"a revocation record", chain.Revocation, chain.EncodeList(l), 1},
		{"a takeover", chain.Signer, chain.EncodeSigner(c2, l), 1},
		{"a handover", chain.Signer, chain.EncodeSigner(c2, nil), 0},
		{"a backup", chain.Backup, []byte("x"), 0},
		{"junk as a revocation", chain.Revocation, []byte("x"), 0},
	}
	for _, c := range cases {
		if got := carriedLists(c.kind, c.body); len(got) != c.want {
			t.Errorf("%s: %d lists, want %d", c.name, len(got), c.want)
		}
	}
}
