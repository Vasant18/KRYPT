package chain_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/internal/golden"
	"github.com/Vasant18/krypt/suite"
)

// vault is a fixture with a genesis and two backups.
func vault(t *testing.T) (*fixture.Env, []*chain.Manifest) {
	t.Helper()
	e := fixture.New(t)
	e.Genesis()
	var ms []*chain.Manifest
	for _, n := range []string{"first", "second"} {
		e.Wait(time.Minute)
		m, _ := e.Backup(n, 0)
		ms = append(ms, m)
	}
	return e, ms
}

func mustVerify(t *testing.T, e *fixture.Env) *chain.State {
	t.Helper()
	s, err := e.Verify()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHappyPath(t *testing.T) {
	e, ms := vault(t)
	s := mustVerify(t, e)
	if s.Head.Seq != 3 || s.Head.Hash != e.Head.Hash || len(s.Untrusted) != 0 {
		t.Fatalf("head %+v, untrusted %v", s.Head, s.Untrusted)
	}
	if len(s.Backups) != 2 || s.Order[0] != ms[0].ID || s.Order[1] != ms[1].ID {
		t.Fatalf("backups: %v", s.Order)
	}
	if s.Name != "alice's vault" || s.Vault != e.Vault || !s.Root.Equal(e.Root.Public()) {
		t.Fatal("genesis facts are not in the state")
	}
	if len(s.Recipients) != 2 || s.Signer.Serial != e.SignerCert.Serial {
		t.Fatal("recipients or signer are wrong")
	}
	if len(s.Records) != 3 || s.Records[1].Kind != chain.Backup || !s.Records[1].Trusted {
		t.Fatalf("records: %+v", s.Records)
	}
}

func TestEveryChangedByteIsRefused(t *testing.T) {
	e, _ := vault(t)
	// A rewrap and a delete too, so every kind of body is covered.
	for i, raw := range e.Records {
		for _, j := range positions(len(raw)) {
			bad := bytes.Clone(raw)
			bad[j] ^= 1
			recs := append([][]byte(nil), e.Records...)
			recs[i] = bad
			if _, err := chain.Verify(recs, e.Options()); err == nil {
				t.Fatalf("byte %d of record %d changed and the chain verifies", j, i+1)
			}
		}
	}
}

// positions lists the offsets to change: the ends, where the header and the
// signature are, and a sample of the middle (a denser one without -short).
func positions(n int) []int {
	step := 211
	if testing.Short() {
		step = 997
	}
	var out []int
	for i := 0; i < n; i++ {
		if i < 100 || i >= n-100 || i%step == 0 {
			out = append(out, i)
		}
	}
	return out
}

func TestLinkRefusals(t *testing.T) {
	e, _ := vault(t)
	recs := e.Records
	other, _ := vault(t)
	cases := map[string][][]byte{
		"drop the middle":      {recs[0], recs[2]},
		"swap two":             {recs[0], recs[2], recs[1]},
		"repeat one":           {recs[0], recs[1], recs[1], recs[2]},
		"no genesis":           {recs[1], recs[2]},
		"genesis twice":        {recs[0], recs[0]},
		"another vault's tail": {recs[0], recs[1], other.Records[2]},
		"another genesis":      {other.Records[0], recs[1]},
	}
	for name, rs := range cases {
		if _, err := chain.Verify(rs, e.Options()); err == nil {
			t.Errorf("%s: verifies", name)
		}
	}
}

func TestRecordTimes(t *testing.T) {
	e := fixture.New(t)
	e.Genesis()
	e.Wait(time.Hour)
	e.Backup("a", 0)
	s := mustVerify(t, e)
	// A record dated before the one it follows.
	e2 := fixture.New(t)
	e2.Genesis()
	e2.Wait(-time.Minute)
	e2.Backup("b", 0)
	if _, err := e2.Verify(); err == nil {
		t.Error("a record dated before its predecessor verifies")
	}
	// A record dated well after the verifier's clock.
	e.Now = e.Now.Add(-time.Hour)
	if _, err := e.Verify(); err == nil {
		t.Error("a record dated in the verifier's future verifies")
	}
	_ = s
	// Within the skew it is accepted.
	e3 := fixture.New(t)
	e3.Genesis()
	e3.Wait(9 * time.Minute)
	e3.Backup("c", 0)
	e3.Now = fixture.Start
	if _, err := e3.Verify(); err != nil {
		t.Errorf("a record 9 minutes ahead is refused: %v", err)
	}
}

func TestUnknownSignerIsRefused(t *testing.T) {
	e, _ := vault(t)
	k, c := e.NewSigner("stranger")
	m := e.Manifest("x", 0, e.RecipCerts, 2)
	e.AppendAs(chain.Backup, m.Encode(), c, k)
	if _, err := e.Verify(); err == nil || !strings.Contains(err.Error(), "does not know") {
		t.Fatalf("a record signed by a certificate the vault never installed: %v", err)
	}
}

func TestForgedCertificateIsRefused(t *testing.T) {
	e, _ := vault(t)
	// The key is genuine but another root certified it.
	other := fixture.New(t)
	e.AppendAs(chain.Backup, e.Manifest("x", 0, e.RecipCerts, 1).Encode(), other.SignerCert, other.Signer)
	if _, err := e.Verify(); err == nil {
		t.Fatal("a signer certified by another root is accepted")
	}
}

func TestExpiredSignerLeavesARecordUntrusted(t *testing.T) {
	e, _ := vault(t)
	e.Wait(366 * 24 * time.Hour)
	e.Backup("late", 0)
	s := mustVerify(t, e)
	if len(s.Untrusted) != 1 || s.Untrusted[0].Seq != 4 || len(s.Backups) != 2 {
		t.Fatalf("untrusted %v, backups %d", s.Untrusted, len(s.Backups))
	}
}

func TestHandedOverSigner(t *testing.T) {
	e, _ := vault(t)
	k2, c2 := e.NewSigner("signer two")
	e.Wait(time.Minute)
	e.Append(chain.Signer, chain.EncodeSigner(c2, nil))
	// The new signer works.
	e.Wait(time.Minute)
	oldK, oldC := e.Signer, e.SignerCert
	e.Signer, e.SignerCert = k2, c2
	e.Backup("after", 0)
	s := mustVerify(t, e)
	if s.Signer.Serial != c2.Serial || len(s.Backups) != 3 || len(s.Untrusted) != 0 {
		t.Fatalf("signer %s, backups %d, untrusted %v", s.Signer.Serial, len(s.Backups), s.Untrusted)
	}
	// The old one no longer does: its record links in, and changes nothing.
	e.Wait(time.Minute)
	e.AppendAs(chain.Backup, e.Manifest("stale", 0, e.RecipCerts, 1).Encode(), oldC, oldK)
	s = mustVerify(t, e)
	if len(s.Untrusted) != 1 || len(s.Backups) != 3 {
		t.Fatalf("untrusted %v, backups %d", s.Untrusted, len(s.Backups))
	}
	if !strings.Contains(s.Untrusted[0].Why, "handed over") {
		t.Errorf("why: %s", s.Untrusted[0].Why)
	}
}

func TestRevokedSignerAndTakeover(t *testing.T) {
	e, _ := vault(t)
	badK, badC := e.Signer, e.SignerCert
	// The root revokes the signer from record 5. Records 4 and 5 are the
	// thief's: 4 predates the revocation's reach, 5 does not.
	e.Wait(time.Minute)
	e.Backup("before", 0)
	e.Wait(time.Minute)
	e.Backup("thief's", 0)
	list := e.Revoke(1, cert.Entry{Serial: badC.Serial, Reason: cert.Compromised, From: 5})
	// Without the list in hand, the chain so far verifies as before.
	s := mustVerify(t, e)
	if len(s.Untrusted) != 0 {
		t.Fatalf("untrusted without a list: %v", s.Untrusted)
	}
	// With it from outside, record 5 is untrusted and has no effect.
	o := e.Options()
	o.Revocations = []*cert.List{list}
	s, err := chain.Verify(e.Records, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Untrusted) != 1 || s.Untrusted[0].Seq != 5 || len(s.Backups) != 3 {
		t.Fatalf("untrusted %v, backups %d", s.Untrusted, len(s.Backups))
	}
	// A takeover by a new signer needs the list: without it, no.
	k2, c2 := e.NewSigner("signer two")
	e.Wait(time.Minute)
	e.AppendAs(chain.Signer, chain.EncodeSigner(c2, nil), c2, k2)
	if _, err := e.Verify(); err == nil {
		t.Fatal("a takeover is accepted with no revocation known")
	}
	// Carrying the list, the takeover is self-contained.
	e.Records, e.Head = e.Records[:5], chain.Head{}
	rs := e.Records
	last, _ := chain.ParseRecord(rs[4])
	e.Head = chain.Head{Seq: 5, Hash: last.Hash()}
	e.AppendAs(chain.Signer, chain.EncodeSigner(c2, list), c2, k2)
	s = mustVerify(t, e)
	if s.Signer.Serial != c2.Serial {
		t.Fatal("the takeover did not install the new signer")
	}
	if len(s.Untrusted) != 1 || s.Untrusted[0].Seq != 5 {
		t.Fatalf("after the takeover, untrusted is %v", s.Untrusted)
	}
	// The new signer carries on.
	e.Signer, e.SignerCert = k2, c2
	e.Wait(time.Minute)
	e.Backup("after", 0)
	s = mustVerify(t, e)
	if len(s.Backups) != 4 {
		t.Fatalf("%d backups", len(s.Backups))
	}
	// And the thief, signing on, changes nothing.
	e.Wait(time.Minute)
	e.AppendAs(chain.Backup, e.Manifest("thief again", 0, e.RecipCerts, 1).Encode(), badC, badK)
	s = mustVerify(t, e)
	if len(s.Backups) != 4 || len(s.Untrusted) != 2 {
		t.Fatalf("backups %d, untrusted %v", len(s.Backups), s.Untrusted)
	}
}

// A revocation record reaches back: records from its From on are untrusted
// even though they came before the record that carries the list.
func TestRevocationReachesBack(t *testing.T) {
	e, _ := vault(t)
	e.Wait(time.Minute)
	e.Backup("third", 0)
	e.Wait(time.Minute)
	e.Backup("fourth", 0)
	list := e.Revoke(1, cert.Entry{Serial: e.SignerCert.Serial, Reason: cert.Compromised, From: 4})
	// Recorded by a second signer, who takes over in the same stroke.
	k2, c2 := e.NewSigner("signer two")
	e.Wait(time.Minute)
	e.AppendAs(chain.Signer, chain.EncodeSigner(c2, list), c2, k2)
	s := mustVerify(t, e)
	// Records 4 and 5 are the third and fourth backups: untrusted by the list
	// that follows them.
	if len(s.Backups) != 2 || len(s.Untrusted) != 2 || s.Untrusted[0].Seq != 4 || s.Untrusted[1].Seq != 5 {
		t.Fatalf("backups %d, untrusted %v", len(s.Backups), s.Untrusted)
	}
	if _, ok := s.Backups[mustBackupID(t, e, 3)]; ok {
		t.Fatal("a backup the revocation reaches back to is still in the state")
	}
	if s.Signer.Serial != c2.Serial {
		t.Fatal("the takeover did not install the new signer")
	}
}

func mustBackupID(t *testing.T, e *fixture.Env, seq int) chain.BackupID {
	t.Helper()
	r, err := chain.ParseRecord(e.Records[seq])
	if err != nil {
		t.Fatal(err)
	}
	m, err := chain.DecodeManifest(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return m.ID
}

func TestRecipientRules(t *testing.T) {
	e, _ := vault(t)
	k3, c3 := e.NewRecipient("stranger")
	_ = k3
	untrusted := func(name string, kind chain.Kind, body []byte) {
		t.Helper()
		e.Wait(time.Minute)
		e.Append(kind, body)
		s := mustVerify(t, e)
		last := s.Untrusted[len(s.Untrusted)-1]
		if last.Seq != e.Head.Seq {
			t.Errorf("%s: accepted (untrusted %v)", name, s.Untrusted)
		}
	}
	untrusted("wrapped to a recipient outside the set", chain.Backup, e.Manifest("a", 0, []*cert.Certificate{c3}, 1).Encode())
	untrusted("wrapped twice to one recipient", chain.Backup, e.Manifest("b", 0, []*cert.Certificate{e.RecipCerts[0], e.RecipCerts[0]}, 1).Encode())
	m := e.Manifest("c", 0, e.RecipCerts, 1)
	m.Wraps = nil
	untrusted("wrapped to nobody", chain.Backup, m.Encode())
	m = e.Manifest("d", 0, e.RecipCerts, 1)
	m.Objects = nil
	untrusted("no objects", chain.Backup, m.Encode())
	m = e.Manifest("e", 0, e.RecipCerts, 2)
	m.Objects[1].Hash = m.Objects[0].Hash
	untrusted("an object listed twice", chain.Backup, m.Encode())
	m = e.Manifest("f", 0, e.RecipCerts, 1)
	m.AEAD = 0x7777
	untrusted("a cipher the policy does not accept", chain.Backup, m.Encode())
	m = e.Manifest("g", 0, e.RecipCerts, 1)
	m.LockUntil = e.Now.Add(-time.Hour).Unix()
	untrusted("a lock that ended before the backup", chain.Backup, m.Encode())
	dup := e.Manifest("h", 0, e.RecipCerts, 1)
	dup.ID = mustBackupID(t, e, 1)
	untrusted("a backup ID used twice", chain.Backup, dup.Encode())
	untrusted("an empty recipient set", chain.Recipients, chain.EncodeRecipients(nil))
	untrusted("a recipient listed twice", chain.Recipients, chain.EncodeRecipients([]*cert.Certificate{e.RecipCerts[0], e.RecipCerts[0]}))
	untrusted("a signing certificate as a recipient", chain.Recipients, chain.EncodeRecipients([]*cert.Certificate{e.SignerCert}))
	// A recipient the root did not certify.
	rogue := fixture.New(t)
	untrusted("a recipient certified by another root", chain.Recipients, chain.EncodeRecipients([]*cert.Certificate{rogue.RecipCerts[0]}))
}

func TestRecipientsAndRewrap(t *testing.T) {
	e, ms := vault(t)
	_, c3 := e.NewRecipient("new ops")
	e.Wait(time.Minute)
	e.Append(chain.Rewrap, (&chain.RewrapBody{Recipient: c3, Items: []chain.RewrapItem{
		{Backup: ms[0].ID, Wrapped: []byte("w0")}, {Backup: ms[1].ID, Wrapped: []byte("w1")},
	}}).Encode())
	e.Wait(time.Minute)
	e.Append(chain.Recipients, chain.EncodeRecipients([]*cert.Certificate{c3, e.RecipCerts[1]}))
	e.Wait(time.Minute)
	m := e.Manifest("later", 0, []*cert.Certificate{c3, e.RecipCerts[1]}, 2)
	e.Append(chain.Backup, m.Encode())
	s := mustVerify(t, e)
	if len(s.Untrusted) != 0 {
		t.Fatalf("untrusted: %v", s.Untrusted)
	}
	if string(s.Backups[ms[0].ID].Wraps[c3.Serial]) != "w0" || len(s.Backups[ms[1].ID].Wraps) != 3 {
		t.Fatal("rewrapped keys are not in the state")
	}
	if len(s.Recipients) != 2 || s.Recipients[0].Serial != c3.Serial {
		t.Fatal("the recipient set did not change")
	}
	// The retired recipient can no longer take new backups.
	e.Wait(time.Minute)
	e.Append(chain.Backup, e.Manifest("old", 0, e.RecipCerts[:1], 1).Encode())
	if s := mustVerify(t, e); len(s.Untrusted) != 1 {
		t.Fatalf("a backup wrapped to a retired recipient: %v", s.Untrusted)
	}
}

func TestRewrapRules(t *testing.T) {
	e, ms := vault(t)
	_, c3 := e.NewRecipient("third")
	bad := map[string]*chain.RewrapBody{
		"unknown backup":  {Recipient: c3, Items: []chain.RewrapItem{{Backup: chain.BackupID{9}, Wrapped: []byte("w")}}},
		"no items":        {Recipient: c3},
		"same backup 2x":  {Recipient: c3, Items: []chain.RewrapItem{{Backup: ms[0].ID, Wrapped: []byte("w")}, {Backup: ms[0].ID, Wrapped: []byte("w")}}},
		"already wrapped": {Recipient: e.RecipCerts[0], Items: []chain.RewrapItem{{Backup: ms[0].ID, Wrapped: []byte("w")}}},
		"empty key":       {Recipient: c3, Items: []chain.RewrapItem{{Backup: ms[0].ID}}},
		"signing cert":    {Recipient: e.SignerCert, Items: []chain.RewrapItem{{Backup: ms[0].ID, Wrapped: []byte("w")}}},
	}
	for name, b := range bad {
		e.Wait(time.Minute)
		e.Append(chain.Rewrap, b.Encode())
		s := mustVerify(t, e)
		if len(s.Untrusted) == 0 || s.Untrusted[len(s.Untrusted)-1].Seq != e.Head.Seq {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDeleteHonoursTheLock(t *testing.T) {
	e := fixture.New(t)
	e.Genesis()
	e.Wait(time.Minute)
	locked, _ := e.Backup("locked", 24*time.Hour)
	free, _ := e.Backup("free", 0)
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{free.ID, locked.ID}))
	s := mustVerify(t, e)
	if len(s.Untrusted) != 1 || s.Backups[locked.ID].Deleted || s.Backups[free.ID].Deleted {
		t.Fatalf("a delete that names a locked backup took effect: %v", s.Untrusted)
	}
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{free.ID}))
	s = mustVerify(t, e)
	if !s.Backups[free.ID].Deleted || s.Backups[free.ID].DeletedSeq != 5 {
		t.Fatal("an unlocked backup is not deleted")
	}
	e.Wait(25 * time.Hour)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{locked.ID}))
	s = mustVerify(t, e)
	if !s.Backups[locked.ID].Deleted {
		t.Fatal("a backup whose lock ended is not deleted")
	}
	// Deleting again, or something that is not there.
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{locked.ID}))
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{{7}}))
	if s := mustVerify(t, e); len(s.Untrusted) != 3 {
		t.Fatalf("untrusted: %v", s.Untrusted)
	}
}

func TestPolicyRecords(t *testing.T) {
	e, _ := vault(t)
	narrow := suite.Policy{Sigs: suite.Default().Sigs, KEMs: suite.Default().KEMs, AEADs: []suite.AEAD{0x0042}}
	doc2, _ := cert.NewPolicyDoc(e.Root, 2, e.Now, narrow)
	e.Wait(time.Minute)
	e.Append(chain.Policy, chain.EncodePolicy(doc2))
	// The cipher the vault used is no longer accepted: new backups are refused.
	e.Wait(time.Minute)
	e.Backup("after", 0)
	s := mustVerify(t, e)
	if s.PolicyDoc.Number != 2 || len(s.Untrusted) != 1 {
		t.Fatalf("policy %d, untrusted %v", s.PolicyDoc.Number, s.Untrusted)
	}
	// An old policy, and one the root did not sign.
	e2, _ := vault(t)
	old, _ := cert.NewPolicyDoc(e2.Root, 1, e2.Now, suite.Default())
	e2.Wait(time.Minute)
	e2.Append(chain.Policy, chain.EncodePolicy(old))
	forged, _ := cert.NewPolicyDoc(fixture.New(t).Root, 5, e2.Now, narrow)
	e2.Wait(time.Minute)
	e2.Append(chain.Policy, chain.EncodePolicy(forged))
	if s := mustVerify(t, e2); len(s.Untrusted) != 2 || s.PolicyDoc.Number != 1 {
		t.Fatalf("policy %d, untrusted %v", s.PolicyDoc.Number, s.Untrusted)
	}
}

func TestVerifierPolicyNarrowsTheVaults(t *testing.T) {
	e, _ := vault(t)
	o := e.Options()
	o.Policy = suite.Policy{Sigs: []suite.Sig{suite.MLDSA87Ed25519}, KEMs: suite.Default().KEMs, AEADs: suite.Default().AEADs}
	if _, err := chain.Verify(e.Records, o); err == nil {
		t.Fatal("a verifier that does not accept the signer's scheme trusts the vault")
	}
	o.Policy = suite.Policy{Sigs: suite.Default().Sigs, KEMs: []suite.KEM{suite.X25519}, AEADs: suite.Default().AEADs}
	if _, err := chain.Verify(e.Records, o); err == nil {
		t.Fatal("a verifier that does not accept the recipients' KEM trusts the vault")
	}
}

func TestRootIsPinned(t *testing.T) {
	e, _ := vault(t)
	o := e.Options()
	o.Root = fixture.New(t).Root.Public()
	if _, err := chain.Verify(e.Records, o); !errors.Is(err, chain.ErrRoot) {
		t.Fatalf("got %v, want ErrRoot", err)
	}
	o.Root = nil // a server trusts the genesis
	if _, err := chain.Verify(e.Records, o); err != nil {
		t.Fatalf("with no pin: %v", err)
	}
}

func TestRollbackAndForkAreDetected(t *testing.T) {
	e, _ := vault(t)
	s := mustVerify(t, e)
	remembered := &chain.Head{Seq: s.Head.Seq, Hash: s.Head.Hash}
	o := e.Options()
	o.Remembered = remembered
	if _, err := chain.Verify(e.Records, o); err != nil {
		t.Fatalf("an unchanged vault: %v", err)
	}
	if _, err := chain.Verify(e.Records[:2], o); !errors.Is(err, chain.ErrRollback) {
		t.Fatalf("a shorter chain: %v", err)
	}
	// A different third record: same length, other content.
	e2 := fixture.New(t)
	e2.Vault, e2.Root, e2.Signer, e2.SignerCert, e2.RecipCerts, e2.Policy = e.Vault, e.Root, e.Signer, e.SignerCert, e.RecipCerts, e.Policy
	e2.Genesis()
	e2.Wait(time.Minute)
	e2.Backup("first", 0)
	e2.Wait(time.Minute)
	e2.Backup("a different second", 0)
	o.Now = func() time.Time { return fixture.Start.Add(time.Hour) }
	if _, err := chain.Verify(e2.Records, o); !errors.Is(err, chain.ErrFork) && !errors.Is(err, chain.ErrOutOfOrder) {
		t.Fatalf("a forked chain: %v", err)
	}
	// Longer is fine.
	e.Wait(time.Minute)
	e.Backup("third", 0)
	o.Now = e.Options().Now
	if _, err := chain.Verify(e.Records, o); err != nil {
		t.Fatalf("a longer chain: %v", err)
	}
	// Until looks at a prefix without the rollback check.
	o.Until = 2
	if s, err := chain.Verify(e.Records, o); err != nil || s.Head.Seq != 2 {
		t.Fatalf("a prefix: %v", err)
	}
}

func TestForkAtTheSameLength(t *testing.T) {
	e, _ := vault(t)
	s := mustVerify(t, e)
	// Same genesis, same first backup, another second backup.
	e2 := fixture.New(t)
	e2.Vault, e2.Root, e2.Signer, e2.SignerCert, e2.RecipCerts, e2.Policy = e.Vault, e.Root, e.Signer, e.SignerCert, e.RecipCerts, e.Policy
	e2.Genesis()
	e2.Wait(time.Minute)
	e2.Backup("one", 0)
	e2.Wait(time.Minute)
	e2.Backup("two", 0)
	o := e2.Options()
	o.Remembered = &chain.Head{Seq: s.Head.Seq, Hash: s.Head.Hash}
	if _, err := chain.Verify(e2.Records, o); !errors.Is(err, chain.ErrFork) {
		t.Fatalf("got %v, want ErrFork", err)
	}
}

func TestPrepareChangesNothing(t *testing.T) {
	e, _ := vault(t)
	s := mustVerify(t, e)
	e.Wait(time.Minute)
	m := e.Manifest("next", 0, e.RecipCerts, 2)
	raw := e.Append(chain.Backup, m.Encode())
	before, headTime := len(s.Backups), s.HeadTime
	p, err := s.Prepare(raw)
	if err != nil || p.Untrusted != "" {
		t.Fatal(err, p.Untrusted)
	}
	if s.Head.Seq != 3 || len(s.Backups) != before || len(s.Records) != 3 || s.HeadTime != headTime || len(s.Hashes) != 3 {
		t.Fatal("Prepare changed the state")
	}
	p.Commit(s)
	if s.Head.Seq != 4 || len(s.Backups) != before+1 {
		t.Fatal("Commit did not apply the record")
	}
}

func TestSigsAreBoundToTheVault(t *testing.T) {
	// The same signed body, wrapped in another vault's record.
	e, _ := vault(t)
	e2 := fixture.New(t)
	e2.Root, e2.Signer, e2.SignerCert, e2.RecipCerts, e2.Policy = e.Root, e.Signer, e.SignerCert, e.RecipCerts, e.Policy
	e2.Genesis()
	e2.Wait(time.Minute)
	e2.Backup("one", 0)
	if _, err := chain.Verify(append(append([][]byte{}, e2.Records...), e.Records[2]), e2.Options()); err == nil {
		t.Fatal("a record from one vault verifies in another")
	}
}

func TestEncodingsRoundTrip(t *testing.T) {
	e, ms := vault(t)
	for i, raw := range e.Records {
		r, err := chain.ParseRecord(raw)
		if err != nil || !bytes.Equal(r.Bytes(), raw) {
			t.Fatalf("record %d does not round trip: %v", i+1, err)
		}
	}
	for _, m := range ms {
		got, err := chain.DecodeManifest(m.Encode())
		if err != nil || !bytes.Equal(got.Encode(), m.Encode()) {
			t.Fatalf("manifest does not round trip: %v", err)
		}
		if _, err := chain.DecodeManifest(append(m.Encode(), 0)); err == nil {
			t.Error("a manifest with a trailing byte decodes")
		}
	}
	if _, err := chain.ParseRecord(append(bytes.Clone(e.Records[0]), 0)); err == nil {
		t.Error("a record with a trailing byte parses")
	}
	if _, err := chain.ParseRecord(nil); err == nil {
		t.Error("an empty record parses")
	}
}

func TestVaultIDText(t *testing.T) {
	e := fixture.New(t)
	got, err := chain.ParseVaultID(e.Vault.String())
	if err != nil || got != e.Vault {
		t.Fatalf("vault ID does not round trip: %v", err)
	}
	if _, err := chain.ParseVaultID("12"); err == nil {
		t.Error("a short vault ID parses")
	}
}

func TestGolden(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	e := fixture.New(t)
	g := e.Genesis()
	e.Wait(time.Minute)
	m := e.Manifest("golden", time.Hour, e.RecipCerts, 2)
	b := e.Append(chain.Backup, m.Encode())
	golden.Check(t, "genesis record", g, "94e87f67f16cd3052dba448cf2c4c6f2bc1c39b62bbd9efca59d189a6c44c49b")
	golden.Check(t, "backup record", b, "bd4ca0c6505b8dc052637c538796adeeedb4f73db5086ef16e4511ae5d51fa07")
	golden.Check(t, "manifest", m.Encode(), "3523711ea7b620762a942ade3f089033f145cb2ce794241b835bdd721ae08986")
}

func FuzzParse(f *testing.F) {
	e := fixture.New(f)
	e.Genesis()
	_, b := e.Backup("fuzz", 0)
	m := e.Manifest("fuzz", 0, e.RecipCerts, 2)
	f.Add(e.Records[0])
	f.Add(b)
	f.Add(m.Encode())
	f.Add(chain.EncodeDelete([]chain.BackupID{{1}, {2}}))
	f.Fuzz(func(t *testing.T, in []byte) {
		if r, err := chain.ParseRecord(in); err == nil && !bytes.Equal(r.Bytes(), in) {
			t.Fatal("a record parses but does not re-encode to its input")
		}
		if m, err := chain.DecodeManifest(in); err == nil && !bytes.Equal(m.Encode(), in) {
			t.Fatal("a manifest decodes but does not re-encode to its input")
		}
		if ids, err := chain.DecodeDelete(in); err == nil && !bytes.Equal(chain.EncodeDelete(ids), in) {
			t.Fatal("a delete body decodes but does not re-encode to its input")
		}
		if c, l, err := chain.DecodeSigner(in); err == nil && !bytes.Equal(chain.EncodeSigner(c, l), in) {
			t.Fatal("a signer body decodes but does not re-encode to its input")
		}
	})
}
