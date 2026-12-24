package cert

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/Vasant18/krypt/internal/golden"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

var (
	t0  = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	pol = suite.Default()
)

// positions lists the byte offsets to change: all of them, or with -short the
// ends and a sample of the middle.
func positions(n int) []int {
	var out []int
	for i := 0; i < n; i++ {
		if !testing.Short() || i < 48 || i >= n-48 || i%101 == 0 {
			out = append(out, i)
		}
	}
	return out
}

type fixture struct {
	root     *sign.PrivateKey
	signer   *sign.PrivateKey
	recip    *kem.PrivateKey
	signCert *Certificate
	recCert  *Certificate
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	var f fixture
	var err error
	if f.root, err = sign.Generate(suite.MLDSA87Ed25519); err != nil {
		t.Fatal(err)
	}
	if f.signer, err = sign.Generate(suite.MLDSA65Ed25519); err != nil {
		t.Fatal(err)
	}
	if f.recip, err = kem.Generate(suite.XWing); err != nil {
		t.Fatal(err)
	}
	if f.signCert, err = Issue(f.root, "alice signer", UsageSign, f.signer.Public().Bytes(), t0, t0.AddDate(1, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if f.recCert, err = Issue(f.root, "ops recipient", UsageRecipient, f.recip.Public().Bytes(), t0, t0.AddDate(1, 0, 0)); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestIssueParseCheck(t *testing.T) {
	f := newFixture(t)
	at := t0.AddDate(0, 6, 0)
	for _, c := range []*Certificate{f.signCert, f.recCert} {
		got, err := Parse(c.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), c.Bytes()) {
			t.Fatal("a certificate does not re-encode to the same bytes")
		}
		if err := got.Check(f.root.Public(), pol, at); err != nil {
			t.Fatalf("%s: %v", c.Usage, err)
		}
	}
	if k, err := f.signCert.SigningKey(); err != nil || !k.Equal(f.signer.Public()) {
		t.Fatalf("signing key: %v", err)
	}
	if k, err := f.recCert.RecipientKey(); err != nil || !k.Equal(f.recip.Public()) {
		t.Fatalf("recipient key: %v", err)
	}
	if _, err := f.recCert.SigningKey(); err == nil {
		t.Error("a recipient certificate gives a signing key")
	}
	if _, err := f.signCert.RecipientKey(); err == nil {
		t.Error("a signing certificate gives a recipient key")
	}
}

func TestCheckRefusals(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	at := t0.AddDate(0, 6, 0)
	c := f.signCert
	if err := c.Check(other.root.Public(), pol, at); err == nil || !strings.Contains(err.Error(), "not issued by this root") {
		t.Errorf("a certificate checks under another root, or says the wrong thing: %v", err)
	}
	if err := c.Check(f.root.Public(), pol, t0.Add(-time.Second)); !errors.Is(err, ErrValidity) {
		t.Errorf("a certificate is valid before it begins, or the error is not ErrValidity: %v", err)
	}
	if err := c.Check(f.root.Public(), pol, t0.AddDate(1, 0, 1)); !errors.Is(err, ErrValidity) {
		t.Errorf("a certificate is valid after it ends, or the error is not ErrValidity: %v", err)
	}
	if err := c.Check(other.root.Public(), pol, at); errors.Is(err, ErrValidity) {
		t.Error("a forged certificate is reported as merely out of date")
	}
	if c.Check(f.root.Public(), pol, t0) != nil || c.Check(f.root.Public(), pol, t0.AddDate(1, 0, 0)) != nil {
		t.Error("the first and last second of validity are refused")
	}
	// Schemes outside the policy.
	noSign := suite.Policy{Sigs: []suite.Sig{suite.MLDSA87Ed25519}, KEMs: pol.KEMs, AEADs: pol.AEADs}
	if c.Check(f.root.Public(), noSign, at) == nil {
		t.Error("a signing key whose scheme is not accepted is trusted")
	}
	noKEM := suite.Policy{Sigs: pol.Sigs, KEMs: []suite.KEM{suite.X25519}, AEADs: pol.AEADs}
	if f.recCert.Check(f.root.Public(), noKEM, at) == nil {
		t.Error("a recipient key whose scheme is not accepted is trusted")
	}
	noRoot := suite.Policy{Sigs: []suite.Sig{suite.MLDSA65Ed25519}, KEMs: pol.KEMs, AEADs: pol.AEADs}
	if c.Check(f.root.Public(), noRoot, at) == nil {
		t.Error("a root whose scheme is not accepted is trusted")
	}
}

func TestEveryChangedByteIsRefused(t *testing.T) {
	f := newFixture(t)
	at := t0.AddDate(0, 6, 0)
	for _, c := range []*Certificate{f.signCert, f.recCert} {
		enc := c.Bytes()
		for _, i := range positions(len(enc)) {
			bad := bytes.Clone(enc)
			bad[i] ^= 1
			got, err := Parse(bad)
			if err != nil {
				continue
			}
			if got.Check(f.root.Public(), pol, at) == nil {
				t.Fatalf("%s: byte %d of %d changed and the certificate checks", c.Usage, i, len(enc))
			}
		}
	}
}

func TestIssueRefusals(t *testing.T) {
	f := newFixture(t)
	end := t0.AddDate(1, 0, 0)
	if _, err := Issue(f.root, "", UsageSign, f.signer.Public().Bytes(), t0, end); err == nil {
		t.Error("an empty subject is accepted")
	}
	if _, err := Issue(f.root, "bad\x00name", UsageSign, f.signer.Public().Bytes(), t0, end); err == nil {
		t.Error("a subject with a control character is accepted")
	}
	if _, err := Issue(f.root, "x", UsageSign, f.signer.Public().Bytes(), end, t0); err == nil {
		t.Error("a certificate that ends before it begins is accepted")
	}
	if _, err := Issue(f.root, "x", UsageSign, f.recip.Public().Bytes(), t0, end); err == nil {
		t.Error("a recipient key is certified for signing")
	}
	if _, err := Issue(f.root, "x", UsageRecipient, f.signer.Public().Bytes(), t0, end); err == nil {
		t.Error("a signing key is certified as a recipient")
	}
	if _, err := Issue(f.root, "x", Usage(9), f.signer.Public().Bytes(), t0, end); err == nil {
		t.Error("an unknown usage is accepted")
	}
	if _, err := Parse(append(f.signCert.Bytes(), 0)); err == nil {
		t.Error("a certificate with a trailing byte parses")
	}
}

func TestSerialText(t *testing.T) {
	f := newFixture(t)
	got, err := ParseSerial(f.signCert.Serial.String())
	if err != nil || got != f.signCert.Serial {
		t.Fatalf("serial does not round trip: %v", err)
	}
	if _, err := ParseSerial("abc"); err == nil {
		t.Error("a short serial parses")
	}
	if f.signCert.Serial == f.recCert.Serial {
		t.Error("two certificates have one serial")
	}
}

func entry(f fixture, reason Reason, from uint64) Entry {
	return Entry{Serial: f.signCert.Serial, Reason: reason, From: from}
}

func TestRevocationList(t *testing.T) {
	f := newFixture(t)
	e1, e2 := entry(f, Compromised, 7), Entry{Serial: f.recCert.Serial, Reason: Retired, From: 3}
	l, err := NewList(f.root, 1, t0, []Entry{e1, e2})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseList(l.Bytes())
	if err != nil || !bytes.Equal(got.Bytes(), l.Bytes()) {
		t.Fatalf("list does not round trip: %v", err)
	}
	if err := got.Check(f.root.Public(), pol); err != nil {
		t.Fatal(err)
	}
	if got.Check(newFixture(t).root.Public(), pol) == nil {
		t.Error("a list checks under another root")
	}
	r := Revocations{}
	r.Add(got)
	if _, ok := r.Covers(f.signCert.Serial, 6); ok {
		t.Error("a certificate is revoked before its From")
	}
	if e, ok := r.Covers(f.signCert.Serial, 7); !ok || e.Reason != Compromised {
		t.Error("a certificate is not revoked at its From")
	}
	if _, ok := r.Covers(Serial{1}, 100); ok {
		t.Error("an unlisted certificate is revoked")
	}
	enc := l.Bytes()
	for _, i := range positions(len(enc)) {
		bad := bytes.Clone(enc)
		bad[i] ^= 1
		if p, err := ParseList(bad); err == nil && p.Check(f.root.Public(), pol) == nil {
			t.Fatalf("byte %d of the list changed and it checks", i)
		}
	}
}

func TestListRefusals(t *testing.T) {
	f := newFixture(t)
	if _, err := NewList(f.root, 0, t0, nil); err == nil {
		t.Error("list number 0 is accepted")
	}
	if _, err := NewList(f.root, 1, t0, []Entry{entry(f, Retired, 0)}); err == nil {
		t.Error("an entry from record 0 is accepted")
	}
	if _, err := NewList(f.root, 1, t0, []Entry{entry(f, 9, 1)}); err == nil {
		t.Error("an unknown reason is accepted")
	}
	if _, err := NewList(f.root, 1, t0, []Entry{entry(f, Retired, 1), entry(f, Compromised, 2)}); err == nil {
		t.Error("a serial listed twice is accepted")
	}
}

// A list whose entries are not in serial order has a second encoding of the
// same content, so it is refused even with a valid signature.
func TestUnorderedListIsRefused(t *testing.T) {
	f := newFixture(t)
	a, b := Entry{Serial: Serial{1}, Reason: Retired, From: 1}, Entry{Serial: Serial{2}, Reason: Retired, From: 1}
	for name, entries := range map[string][]Entry{"descending": {b, a}, "equal": {a, a}} {
		l := &List{Number: 1, Time: t0.Unix(), Entries: entries}
		l.tbs = l.tbsBytes()
		l.Sig, _ = f.root.Sign(purposeList, l.tbs)
		if _, err := ParseList(l.Bytes()); err == nil {
			t.Errorf("%s: a list out of order parses", name)
		}
	}
	l := &List{Number: 1, Time: t0.Unix(), Entries: []Entry{a, b}}
	l.tbs = l.tbsBytes()
	l.Sig, _ = f.root.Sign(purposeList, l.tbs)
	if _, err := ParseList(l.Bytes()); err != nil {
		t.Errorf("a list in order is refused: %v", err)
	}
}

func TestExtends(t *testing.T) {
	f := newFixture(t)
	mk := func(n uint64, es ...Entry) *List {
		l, err := NewList(f.root, n, t0, es)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	base := mk(1, entry(f, Retired, 10))
	rec := Entry{Serial: f.recCert.Serial, Reason: Retired, From: 4}
	ok := map[string]*List{
		"add an entry":        mk(2, entry(f, Retired, 10), rec),
		"stricter reason":     mk(2, entry(f, Compromised, 10)),
		"earlier from":        mk(2, entry(f, Retired, 5)),
		"stricter in both":    mk(3, entry(f, Compromised, 2)),
		"from nothing at all": mk(2, entry(f, Retired, 10)),
	}
	for name, l := range ok {
		if err := l.Extends(base); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]*List{
		"same number":     mk(1, entry(f, Retired, 10)),
		"older number":    mk(0 + 1),
		"drops an entry":  mk(2, rec),
		"later from":      mk(2, entry(f, Retired, 11)),
		"weaker reason":   mk(2, entry(f, Retired, 10)),
		"empty successor": mk(2),
	}
	delete(bad, "weaker reason") // same as the base: not weaker
	for name, l := range bad {
		if l.Extends(base) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	weaker := mk(2, entry(f, Retired, 10))
	if weaker.Extends(mk(1, entry(f, Compromised, 10))) == nil {
		t.Error("a list that makes a compromise only a retirement is accepted")
	}
	if mk(1).Extends(nil) != nil {
		t.Error("a first list needs no predecessor")
	}
}

func TestRevocationsKeepTheStrictestEntry(t *testing.T) {
	f := newFixture(t)
	a, _ := NewList(f.root, 1, t0, []Entry{entry(f, Compromised, 9)})
	b, _ := NewList(f.root, 2, t0, []Entry{entry(f, Retired, 4)})
	for _, order := range [][]*List{{a, b}, {b, a}} {
		r := Revocations{}
		for _, l := range order {
			r.Add(l)
		}
		if e := r[f.signCert.Serial]; e.From != 4 || e.Reason != Compromised {
			t.Fatalf("merged entry is %+v, want from 4 compromised", e)
		}
	}
}

func TestPolicyDoc(t *testing.T) {
	f := newFixture(t)
	d, err := NewPolicyDoc(f.root, 1, t0, pol)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePolicyDoc(d.Bytes())
	if err != nil || !bytes.Equal(got.Bytes(), d.Bytes()) {
		t.Fatalf("policy does not round trip: %v", err)
	}
	if err := got.Check(f.root.Public(), pol); err != nil {
		t.Fatal(err)
	}
	if got.Check(newFixture(t).root.Public(), pol) == nil {
		t.Error("a policy checks under another root")
	}
	enc := d.Bytes()
	for _, i := range positions(len(enc)) {
		bad := bytes.Clone(enc)
		bad[i] ^= 1
		if p, err := ParsePolicyDoc(bad); err == nil && p.Check(f.root.Public(), pol) == nil {
			t.Fatalf("byte %d of the policy changed and it checks", i)
		}
	}
	if _, err := NewPolicyDoc(f.root, 0, t0, pol); err == nil {
		t.Error("policy 0 is accepted")
	}
	if _, err := NewPolicyDoc(f.root, 1, t0, suite.Policy{Sigs: pol.Sigs}); err == nil {
		t.Error("a policy that accepts no cipher is accepted")
	}
	dup := suite.Policy{Sigs: []suite.Sig{suite.MLDSA65Ed25519, suite.MLDSA65Ed25519}, KEMs: pol.KEMs, AEADs: pol.AEADs}
	dd, err := NewPolicyDoc(f.root, 1, t0, dup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePolicyDoc(dd.Bytes()); err == nil {
		t.Error("a policy that lists a scheme twice parses")
	}
}

func TestGolden(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	f := newFixture(t)
	l, _ := NewList(f.root, 1, t0, []Entry{entry(f, Compromised, 7)})
	d, _ := NewPolicyDoc(f.root, 1, t0, pol)
	golden.Check(t, "signing certificate", f.signCert.Bytes(), "251eaa4bef4b6660e3ed12607a96bf6c0a22a0f0456bfb14a34f07cf042c9ace")
	golden.Check(t, "recipient certificate", f.recCert.Bytes(), "721b6b5d3d6e64f807d5d2953f7e038a97f7577eb62034d6bc93de38ec3e092d")
	golden.Check(t, "revocation list", l.Bytes(), "33ca65fac0e29558c2d4c04f66d3a4f98302dd4b7c86af16d3fd516e06ded0e3")
	golden.Check(t, "policy", d.Bytes(), "e42a955e44d44119ad29befebaeb76dcd3cf665461c042f80c755322679cce7b")
}

func FuzzParse(f *testing.F) {
	fx := newFixture(f)
	l, _ := NewList(fx.root, 1, t0, []Entry{entry(fx, Retired, 2)})
	d, _ := NewPolicyDoc(fx.root, 1, t0, pol)
	f.Add(fx.signCert.Bytes())
	f.Add(fx.recCert.Bytes())
	f.Add(l.Bytes())
	f.Add(d.Bytes())
	f.Fuzz(func(t *testing.T, in []byte) {
		if c, err := Parse(in); err == nil && !bytes.Equal(c.Bytes(), in) {
			t.Fatal("a certificate parses but does not re-encode to its input")
		}
		if x, err := ParseList(in); err == nil && !bytes.Equal(x.Bytes(), in) {
			t.Fatal("a list parses but does not re-encode to its input")
		}
		if p, err := ParsePolicyDoc(in); err == nil && !bytes.Equal(p.Bytes(), in) {
			t.Fatal("a policy parses but does not re-encode to its input")
		}
	})
}
