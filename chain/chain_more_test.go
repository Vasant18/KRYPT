package chain_test

import (
	"testing"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/fixture"
	"github.com/Vasant18/krypt/suite"
)

// craft signs a record with the fixture's signer but with fields the fixture
// would not choose.
func craft(t *testing.T, e *fixture.Env, vault chain.VaultID, seq uint64, prev chain.Hash, kind chain.Kind, body []byte) []byte {
	t.Helper()
	r, err := chain.New(vault, seq, prev, e.Now.Unix(), kind, body, e.SignerCert, e.Signer)
	if err != nil {
		t.Fatal(err)
	}
	return r.Bytes()
}

func TestBadLinksWithGoodSignatures(t *testing.T) {
	e, _ := vault(t)
	e.Wait(time.Minute)
	body := e.Manifest("x", 0, e.RecipCerts, 1).Encode()
	other := fixture.New(t).Vault
	genesis := &chain.GenesisBody{Name: "again", Root: e.Root.Public().Bytes(), Policy: e.Policy, Signer: e.SignerCert, Recipients: e.RecipCerts}
	cases := map[string][]byte{
		"a gap in the numbers":      craft(t, e, e.Vault, e.Head.Seq+2, e.Head.Hash, chain.Backup, body),
		"a repeated number":         craft(t, e, e.Vault, e.Head.Seq, e.Head.Hash, chain.Backup, body),
		"a wrong previous hash":     craft(t, e, e.Vault, e.Head.Seq+1, chain.Hash{1}, chain.Backup, body),
		"another vault":             craft(t, e, other, e.Head.Seq+1, e.Head.Hash, chain.Backup, body),
		"a second genesis":          craft(t, e, e.Vault, e.Head.Seq+1, e.Head.Hash, chain.Genesis, genesis.Encode()),
		"a genesis that is not one": craft(t, e, e.Vault, 1, chain.Hash{}, chain.Backup, body),
	}
	for name, rec := range cases {
		recs := append(append([][]byte(nil), e.Records...), rec)
		if name == "a genesis that is not one" {
			recs = [][]byte{rec}
		}
		if _, err := chain.Verify(recs, e.Options()); err == nil {
			t.Errorf("%s: verifies", name)
		}
	}
}

func TestShortLivedSigner(t *testing.T) {
	e := fixture.New(t)
	e.Signer, e.SignerCert = e.NewSignerFor("short", 30*24*time.Hour)
	e.Genesis()
	e.Wait(time.Minute)
	e.Backup("in time", 0)
	e.Wait(31 * 24 * time.Hour)
	e.Backup("too late", 0)
	s := mustVerify(t, e)
	if len(s.Backups) != 1 || len(s.Untrusted) != 1 || s.Untrusted[0].Seq != 3 {
		t.Fatalf("backups %d, untrusted %v", len(s.Backups), s.Untrusted)
	}
}

func TestPolicyThatDropsTheSignersScheme(t *testing.T) {
	e, _ := vault(t)
	p := suite.Policy{Sigs: []suite.Sig{suite.MLDSA87Ed25519}, KEMs: suite.Default().KEMs, AEADs: suite.Default().AEADs}
	doc, _ := cert.NewPolicyDoc(e.Root, 2, e.Now, p)
	e.Wait(time.Minute)
	e.Append(chain.Policy, chain.EncodePolicy(doc))
	e.Wait(time.Minute)
	e.Backup("signed with a scheme the policy dropped", 0)
	if _, err := e.Verify(); err == nil {
		t.Fatal("a record signed with a scheme the vault no longer accepts verifies")
	}
}

func TestGenesisRefusals(t *testing.T) {
	e := fixture.New(t)
	rogue := fixture.New(t)
	_, strangerRecip := e.NewRecipient("x")
	forgedRecip := rogue.RecipCerts[0]
	good := func() *chain.GenesisBody {
		return &chain.GenesisBody{Name: "v", Root: e.Root.Public().Bytes(), Policy: e.Policy, Signer: e.SignerCert, Recipients: e.RecipCerts}
	}
	mk := func(mod func(*chain.GenesisBody)) [][]byte {
		g := good()
		mod(g)
		return [][]byte{craft(t, e, e.Vault, 1, chain.Hash{}, chain.Genesis, g.Encode())}
	}
	cases := map[string][][]byte{
		"a policy the root did not sign":  mk(func(g *chain.GenesisBody) { g.Policy = rogue.Policy }),
		"a signer another root certified": mk(func(g *chain.GenesisBody) { g.Signer = rogue.SignerCert }),
		"a recipient as the signer":       mk(func(g *chain.GenesisBody) { g.Signer = e.RecipCerts[0] }),
		"no recipients":                   mk(func(g *chain.GenesisBody) { g.Recipients = nil }),
		"a recipient listed twice":        mk(func(g *chain.GenesisBody) { g.Recipients = []*cert.Certificate{e.RecipCerts[0], e.RecipCerts[0]} }),
		"a signing cert as a recipient":   mk(func(g *chain.GenesisBody) { g.Recipients = []*cert.Certificate{e.SignerCert} }),
		"a forged recipient":              mk(func(g *chain.GenesisBody) { g.Recipients = []*cert.Certificate{forgedRecip} }),
		"no name":                         mk(func(g *chain.GenesisBody) { g.Name = "" }),
	}
	_ = strangerRecip
	for name, recs := range cases {
		if _, err := chain.Verify(recs, e.Options()); err == nil {
			t.Errorf("%s: verifies", name)
		}
	}
	// Signed by a certificate other than the one in its own body.
	k2, c2 := e.NewSigner("other")
	r, _ := chain.New(e.Vault, 1, chain.Hash{}, e.Now.Unix(), chain.Genesis, good().Encode(), c2, k2)
	if _, err := chain.Verify([][]byte{r.Bytes()}, e.Options()); err == nil {
		t.Error("a genesis signed by a certificate that is not its own signer verifies")
	}
	// Labelled with one certificate, signed with the key of the one in its body.
	mislabelled, _ := chain.New(e.Vault, 1, chain.Hash{}, e.Now.Unix(), chain.Genesis, good().Encode(), c2, e.Signer)
	if _, err := chain.Verify([][]byte{mislabelled.Bytes()}, e.Options()); err == nil {
		t.Error("a genesis whose signer label is not its signer's certificate verifies")
	}
	if _, err := chain.Verify(mk(func(*chain.GenesisBody) {}), e.Options()); err != nil {
		t.Fatalf("the unmodified genesis is refused: %v", err)
	}
}

func TestRewrapOfADeletedBackupIsUntrusted(t *testing.T) {
	e, ms := vault(t)
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{ms[0].ID}))
	_, c3 := e.NewRecipient("third")
	e.Wait(time.Minute)
	e.Append(chain.Rewrap, (&chain.RewrapBody{Recipient: c3, Items: []chain.RewrapItem{{Backup: ms[0].ID, Wrapped: []byte("w")}}}).Encode())
	s := mustVerify(t, e)
	if len(s.Untrusted) != 1 || s.Untrusted[0].Seq != e.Head.Seq {
		t.Fatalf("untrusted: %v", s.Untrusted)
	}
}

func TestARevokedRecipientTakesNoNewBackups(t *testing.T) {
	e, _ := vault(t)
	list := e.Revoke(1, cert.Entry{Serial: e.RecipCerts[0].Serial, Reason: cert.Compromised, From: 4})
	e.Wait(time.Minute)
	e.Backup("wrapped to the revoked", 0)
	o := e.Options()
	o.Revocations = []*cert.List{list}
	s, err := chain.Verify(e.Records, o)
	if err != nil || len(s.Untrusted) != 1 || s.Untrusted[0].Seq != 4 {
		t.Fatalf("err %v, untrusted %v", err, s.Untrusted)
	}
	// Before its From, the same recipient is fine.
	list = e.Revoke(1, cert.Entry{Serial: e.RecipCerts[0].Serial, Reason: cert.Compromised, From: 5})
	o.Revocations = []*cert.List{list}
	if s, err := chain.Verify(e.Records, o); err != nil || len(s.Untrusted) != 0 {
		t.Fatalf("err %v, untrusted %v", err, s.Untrusted)
	}
}

func TestInstallingASignerTwiceIsUntrusted(t *testing.T) {
	e, _ := vault(t)
	k2, c2 := e.NewSigner("two")
	e.Wait(time.Minute)
	e.Append(chain.Signer, chain.EncodeSigner(c2, nil))
	// The new signer hands back to the old certificate.
	e.Signer, e.SignerCert = k2, c2
	oldCert := mustCert(t, e, 0)
	e.Wait(time.Minute)
	e.Append(chain.Signer, chain.EncodeSigner(oldCert, nil))
	s := mustVerify(t, e)
	if len(s.Untrusted) != 1 || s.Signer.Serial != c2.Serial {
		t.Fatalf("untrusted %v, signer %s", s.Untrusted, s.Signer.Serial)
	}
}

func mustCert(t *testing.T, e *fixture.Env, _ int) *cert.Certificate {
	t.Helper()
	r, err := chain.ParseRecord(e.Records[0])
	if err != nil {
		t.Fatal(err)
	}
	g, err := chain.DecodeGenesis(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return g.Signer
}

// A list the root did not sign revokes nothing, however it arrives.
func TestForgedListRevokesNothing(t *testing.T) {
	e, _ := vault(t)
	forged := fixture.New(t).Revoke(1, cert.Entry{Serial: e.SignerCert.Serial, Reason: cert.Compromised, From: 2})
	e.Wait(time.Minute)
	e.Append(chain.Revocation, chain.EncodeList(forged))
	e.Wait(time.Minute)
	e.Backup("still trusted", 0)
	s := mustVerify(t, e)
	// The revocation record itself is untrusted: its list does not verify.
	if len(s.Untrusted) != 1 || s.Untrusted[0].Seq != 4 {
		t.Fatalf("untrusted %v", s.Untrusted)
	}
	if len(s.Backups) != 3 {
		t.Fatalf("a forged list revoked the signer: %d backups", len(s.Backups))
	}
	if len(s.Revocations) != 0 {
		t.Fatal("a forged list is in the state")
	}
}

// The server never has the whole chain before it: a record is applied as it
// comes. It must reach the same state replay does.
func TestIncrementalApplyMatchesVerify(t *testing.T) {
	e, ms := vault(t)
	k2, c2 := e.NewSigner("two")
	e.Wait(time.Minute)
	list := e.Revoke(1, cert.Entry{Serial: e.SignerCert.Serial, Reason: cert.Compromised, From: 5})
	oldK, oldC := e.Signer, e.SignerCert
	e.Append(chain.Revocation, chain.EncodeList(list))
	e.Wait(time.Minute)
	e.AppendAs(chain.Signer, chain.EncodeSigner(c2, list), c2, k2)
	e.Signer, e.SignerCert = k2, c2
	e.Wait(time.Minute)
	e.Backup("by two", 0)
	e.Wait(time.Minute)
	e.AppendAs(chain.Backup, e.Manifest("by the revoked", 0, e.RecipCerts, 1).Encode(), oldC, oldK)
	e.Wait(time.Minute)
	e.Append(chain.Delete, chain.EncodeDelete([]chain.BackupID{ms[0].ID}))

	want := mustVerify(t, e)
	o := e.Options()
	o.Root = nil
	got := chain.NewState(o)
	for _, raw := range e.Records {
		if _, _, err := got.Apply(raw); err != nil {
			t.Fatal(err)
		}
	}
	if got.Head != want.Head || len(got.Backups) != len(want.Backups) || len(got.Untrusted) != len(want.Untrusted) ||
		got.Signer.Serial != want.Signer.Serial || len(got.Revocations) != len(want.Revocations) {
		t.Fatalf("incremental: head %v backups %d untrusted %v revocations %d; replay: head %v backups %d untrusted %v revocations %d",
			got.Head, len(got.Backups), got.Untrusted, len(got.Revocations), want.Head, len(want.Backups), want.Untrusted, len(want.Revocations))
	}
	if len(want.Untrusted) != 1 || !want.Backups[ms[0].ID].Deleted {
		t.Fatalf("scenario did not play out: untrusted %v", want.Untrusted)
	}
}

func TestHandoverCarryingAForgedListIsUntrusted(t *testing.T) {
	e, _ := vault(t)
	_, c2 := e.NewSigner("two")
	forged := fixture.New(t).Revoke(1, cert.Entry{Serial: e.SignerCert.Serial, Reason: cert.Retired, From: 4})
	e.Wait(time.Minute)
	e.Append(chain.Signer, chain.EncodeSigner(c2, forged))
	s := mustVerify(t, e)
	if len(s.Untrusted) != 1 || s.Signer.Serial != e.SignerCert.Serial {
		t.Fatalf("untrusted %v, signer %s", s.Untrusted, s.Signer.Serial)
	}
}
