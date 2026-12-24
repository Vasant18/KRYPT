package vault

import (
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/store"
)

func TestRotateRecipient(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:4])
	b1 := v.backup(t, src, 0)
	b2 := v.backup(t, src, 0)
	newKey, newCert := v.NewRecipient("new ops")
	v.Wait(time.Minute)
	n, err := v.V.RotateRecipient(ctx, RotateRecipientOptions{Old: v.Recips[0], New: newCert, Drop: []cert.Serial{v.RecipCerts[0].Serial}, Signer: v.signer()})
	if err != nil || n != 2 {
		t.Fatalf("rewrapped %d: %v", n, err)
	}
	st, err := v.V.Open(ctx)
	if err != nil || len(st.Untrusted) != 0 {
		t.Fatalf("after rotation: %v %v", err, st.Untrusted)
	}
	if len(st.Recipients) != 2 || st.Recipients[0].Serial != newCert.Serial || st.Recipients[1].Serial != v.RecipCerts[1].Serial {
		t.Fatalf("recipients: %v", st.Recipients)
	}
	// The new key opens the old backups. The data was not touched.
	for i, id := range []chain.BackupID{b1.ID, b2.ID} {
		to := filepath.Join(v.Dir, "n", string(rune('a'+i)))
		os.MkdirAll(filepath.Dir(to), 0o700)
		if _, err := v.V.Restore(ctx, id, RestoreOptions{Key: newKey, Target: to}); err != nil {
			t.Fatalf("new key, backup %d: %v", i, err)
		}
		sameTrees(t, snapshot(t, src), snapshot(t, to))
	}
	// A backup made now is wrapped to the new set only.
	b3 := v.backup(t, src, 0)
	if _, err := v.V.Restore(ctx, b3.ID, RestoreOptions{Key: v.Recips[0], Target: filepath.Join(v.Dir, "o3")}); !errors.Is(err, ErrNotRecipient) {
		t.Errorf("the dropped recipient opens a new backup: %v", err)
	}
	if _, err := v.V.Restore(ctx, b3.ID, RestoreOptions{Key: newKey, Target: filepath.Join(v.Dir, "n3")}); err != nil {
		t.Errorf("the new recipient cannot open a new backup: %v", err)
	}
	// The escrow recipient was never dropped.
	if _, err := v.V.Restore(ctx, b3.ID, RestoreOptions{Key: v.Recips[1], Target: filepath.Join(v.Dir, "e3")}); err != nil {
		t.Errorf("the escrow recipient cannot open a new backup: %v", err)
	}
	// Rotating again to the same recipient does nothing.
	v.Wait(time.Minute)
	if n, err := v.V.RotateRecipient(ctx, RotateRecipientOptions{Old: newKey, New: newCert, Signer: v.signer()}); err != nil || n != 0 {
		t.Fatalf("a repeat: %d %v", n, err)
	}
}

func TestRotateRecipientRefusals(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	_, newCert := v.NewRecipient("new")
	stranger, _ := kem.Generate(0x647a)
	if _, err := v.V.RotateRecipient(ctx, RotateRecipientOptions{Old: stranger, New: newCert, Signer: v.signer()}); err == nil {
		t.Error("rotating from a key that is not a recipient")
	}
	k2, c2 := v.NewSigner("not the signer")
	if _, err := v.V.RotateRecipient(ctx, RotateRecipientOptions{Old: v.Recips[0], New: newCert, Signer: Signer{c2, k2}}); !errors.Is(err, ErrNotSigner) {
		t.Errorf("rotating with another signer: %v", err)
	}
	if _, err := v.V.RotateRecipient(ctx, RotateRecipientOptions{Old: v.Recips[0], New: v.SignerCert, Signer: v.signer()}); err == nil {
		t.Error("a signing certificate as the new recipient")
	}
}

func TestRotateSigner(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	k2, c2 := v.NewSigner("signer two")
	v.Wait(time.Minute)
	if err := v.V.ChangeSigner(ctx, ChangeSignerOptions{New: Signer{c2, k2}, Old: ptr(v.signer())}); err != nil {
		t.Fatal(err)
	}
	// The old signer can no longer back up.
	if _, err := v.V.Backup(ctx, src, BackupOptions{Signer: v.Env.Signer, SignerCert: v.SignerCert}); !errors.Is(err, ErrNotSigner) {
		t.Fatalf("the old signer: %v", err)
	}
	v.Wait(time.Minute)
	r, err := v.V.Backup(ctx, src, BackupOptions{Signer: k2, SignerCert: c2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.restore(t, r.ID, filepath.Join(v.Dir, "o")); err != nil {
		t.Fatal(err)
	}
	// The change is a record the old signer signed: a stranger cannot do it.
	k3, c3 := v.NewSigner("signer three")
	if err := v.V.ChangeSigner(ctx, ChangeSignerOptions{New: Signer{c3, k3}, Old: &Signer{c2, k3}}); !errors.Is(err, ErrNotSigner) {
		t.Fatalf("a handover with the wrong key: %v", err)
	}
	if err := v.V.ChangeSigner(ctx, ChangeSignerOptions{New: Signer{c3, k3}}); err == nil {
		t.Fatal("a takeover with no revocation list")
	}
}

func ptr[T any](x T) *T { return &x }

func TestSignerCompromise(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	good := v.backup(t, src, 0)
	thief := Signer{v.SignerCert, v.Env.Signer}
	// The thief signs on, with the stolen key, until the root acts.
	v.backup(t, src, 0)
	st, _ := v.V.Open(ctx)
	revokeFrom := st.Head.Seq + 1
	v.Wait(time.Minute)
	stolen, err := v.V.Backup(ctx, src, BackupOptions{Signer: thief.Key, SignerCert: thief.Cert, Name: "thief's"})
	if err != nil {
		t.Fatal(err)
	}
	list := v.Revoke(1, cert.Entry{Serial: v.SignerCert.Serial, Reason: cert.Compromised, From: revokeFrom})
	k2, c2 := v.NewSigner("replacement")
	v.Wait(time.Minute)
	// A takeover: the new signer signs, carrying the list.
	if err := v.V.ChangeSigner(ctx, ChangeSignerOptions{New: Signer{c2, k2}, List: list}); err != nil {
		t.Fatal(err)
	}
	st, err = v.V.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Untrusted) != 1 || st.Untrusted[0].Seq != revokeFrom || st.Signer.Serial != c2.Serial {
		t.Fatalf("untrusted %v, signer %s", st.Untrusted, st.Signer.Serial)
	}
	// The thief's backup is not in the vault; the earlier ones are.
	if _, err := v.restore(t, stolen.ID, filepath.Join(v.Dir, "s")); !errors.Is(err, ErrNoBackup) {
		t.Errorf("the thief's backup: %v", err)
	}
	if _, err := v.restore(t, good.ID, filepath.Join(v.Dir, "g")); err != nil {
		t.Errorf("an earlier backup: %v", err)
	}
	// The thief cannot make the vault take another.
	if _, err := v.V.Backup(ctx, src, BackupOptions{Signer: thief.Key, SignerCert: thief.Cert}); !errors.Is(err, ErrNotSigner) {
		t.Errorf("the thief again: %v", err)
	}
}

func TestDelete(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:3])
	locked := v.backup(t, src, 24*time.Hour)
	free := v.backup(t, src, 0)
	before := len(objectNames(t, v.Dir))
	v.Wait(time.Minute)
	if _, err := v.V.Delete(ctx, []chain.BackupID{locked.ID}, v.signer()); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("deleting a locked backup: %v", err)
	}
	if len(objectNames(t, v.Dir)) != before {
		t.Fatal("a refused delete freed objects")
	}
	freed, err := v.V.Delete(ctx, []chain.BackupID{free.ID}, v.signer())
	if err != nil || freed != 4 {
		t.Fatalf("freed %d: %v", freed, err)
	}
	if len(objectNames(t, v.Dir)) != before-4 {
		t.Fatal("the objects were not freed")
	}
	if _, err := v.restore(t, free.ID, filepath.Join(v.Dir, "f")); !errors.Is(err, ErrNoBackup) {
		t.Errorf("a deleted backup: %v", err)
	}
	if _, err := v.restore(t, locked.ID, filepath.Join(v.Dir, "l")); err != nil {
		t.Errorf("the locked backup: %v", err)
	}
	v.Wait(25 * time.Hour)
	if _, err := v.V.Delete(ctx, []chain.BackupID{locked.ID}, v.signer()); err != nil {
		t.Fatalf("deleting after the lock: %v", err)
	}
	if len(objectNames(t, v.Dir)) != 0 {
		t.Fatal("objects remain")
	}
}

func TestConcurrentWritersAllGetIn(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, []file{{"a", []byte("a"), 0o600}})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	ids := make(chan chain.BackupID, 8)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each client has its own view, as separate processes would.
			c := *v.V
			c.Memory = nil
			r, err := c.Backup(ctx, src, BackupOptions{Signer: v.Env.Signer, SignerCert: v.SignerCert})
			if err != nil {
				errs <- err
				return
			}
			ids <- r.ID
		}()
	}
	wg.Wait()
	close(errs)
	close(ids)
	for err := range errs {
		t.Error(err)
	}
	st, err := v.V.Open(ctx)
	if err != nil || len(st.Backups) != 6 || len(st.Untrusted) != 0 {
		t.Fatalf("backups %d, untrusted %v, %v", len(st.Backups), st.Untrusted, err)
	}
	for id := range ids {
		if st.Backups[id] == nil {
			t.Errorf("backup %s is missing", id)
		}
	}
}

func TestRandomTreesRoundTrip(t *testing.T) {
	seeds := 6
	if testing.Short() {
		seeds = 3
	}
	v := newVault(t)
	sizes := []int{0, 1, 2, 100, stream64k - 1, stream64k, stream64k + 1, 2*stream64k + 7}
	names := []string{"a", "b c", "ünï", "文件", "x.y.z", ".hidden", "-dash", "with'quote", "tab\tless"}
	for seed := range seeds {
		rng := rand.New(rand.NewPCG(uint64(seed), 7))
		src := filepath.Join(v.Dir, "src", string(rune('a'+seed)))
		os.MkdirAll(src, 0o700)
		var files []file
		seen := map[string]bool{}
		for range 5 + rng.IntN(25) {
			depth := 1 + rng.IntN(4)
			p := ""
			for range depth {
				n := names[rng.IntN(len(names)-1)] // not the one with a tab
				if p != "" {
					p += "/"
				}
				p += n
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			files = append(files, file{p, randBytes(sizes[rng.IntN(len(sizes))]), os.FileMode(0o400 + rng.IntN(0o377+1)&0o777&^0o4000)})
		}
		// A path may be both a file and a directory in this draw: drop those.
		var ok []file
		for _, f := range files {
			clash := false
			for _, g := range files {
				if len(g.path) > len(f.path) && g.path[:len(f.path)+1] == f.path+"/" {
					clash = true
				}
			}
			if !clash {
				ok = append(ok, f)
			}
		}
		for i := range ok {
			ok[i].mode = ok[i].mode&0o777 | 0o600
		}
		writeTree(t, src, ok)
		r := v.backup(t, src, 0)
		to := filepath.Join(v.Dir, "out", string(rune('a'+seed)))
		os.MkdirAll(filepath.Dir(to), 0o700)
		if _, err := v.restore(t, r.ID, to); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		sameTrees(t, snapshot(t, src), snapshot(t, to))
	}
}

func TestMemoryFile(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.Dir, "src")
	writeTree(t, src, sampleFiles()[:1])
	v.backup(t, src, 0)
	info, err := os.Stat(v.Mem)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("memory file: %v %v", info, err)
	}
	m, err := OpenMemory(v.Mem)
	if err != nil {
		t.Fatal(err)
	}
	h, err := m.Head(v.Env.Vault)
	if err != nil || h == nil || h.Seq != 2 {
		t.Fatalf("remembered head %v %v", h, err)
	}
	// A head is only replaced by a later one.
	if err := m.Update(v.Env.Vault, chain.Head{Seq: 1}, v.Env.Root.Public(), nil); err != nil {
		t.Fatal(err)
	}
	if h, _ := m.Head(v.Env.Vault); h.Seq != 2 {
		t.Fatal("an earlier head replaced a later one")
	}
	// Damage is an error, not an empty memory.
	os.WriteFile(v.Mem, []byte("{not json"), 0o600)
	if _, err := OpenMemory(v.Mem); err == nil {
		t.Error("a damaged memory file is accepted")
	}
	os.WriteFile(v.Mem, []byte(`{"vaults":{"`+v.Env.Vault.String()+`":{"seq":3,"hash":"zz"}}}`), 0o600)
	m, _ = OpenMemory(v.Mem)
	if _, err := m.Head(v.Env.Vault); err == nil {
		t.Error("a remembered head with a bad hash is accepted")
	}
	// No file: an empty memory.
	if m, err := OpenMemory(filepath.Join(v.Dir, "nothing")); err != nil || m == nil {
		t.Error("a missing memory file is not an empty memory")
	}
}

func TestRevocationsAreRemembered(t *testing.T) {
	v := newVault(t)
	list := v.Revoke(1, cert.Entry{Serial: v.RecipCerts[1].Serial, Reason: cert.Retired, From: 2})
	v.Wait(time.Minute)
	if err := v.V.Revoke(ctx, list, v.signer()); err != nil {
		t.Fatal(err)
	}
	m, _ := OpenMemory(v.Mem)
	got := m.Revocations(v.Env.Root.Public())
	if e, ok := got[v.RecipCerts[1].Serial]; !ok || e.From != 2 || e.Reason != cert.Retired {
		t.Fatalf("remembered revocations: %v", got)
	}
	_ = store.ErrConflict
}

func TestPolicyRecord(t *testing.T) {
	v := newVault(t)
	doc, err := cert.NewPolicyDoc(v.Env.Root, 2, v.Env.Now, v.Env.Policy.Policy)
	if err != nil {
		t.Fatal(err)
	}
	v.Wait(time.Minute)
	if err := v.V.SetPolicy(ctx, doc, v.signer()); err != nil {
		t.Fatal(err)
	}
	st, _ := v.V.Open(ctx)
	if st.PolicyDoc.Number != 2 {
		t.Fatal("the policy did not change")
	}
	old, _ := cert.NewPolicyDoc(v.Env.Root, 1, v.Env.Now, v.Env.Policy.Policy)
	v.Wait(time.Minute)
	if err := v.V.SetPolicy(ctx, old, v.signer()); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("an old policy: %v", err)
	}
}
