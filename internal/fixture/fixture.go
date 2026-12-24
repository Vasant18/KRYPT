// Package fixture builds vaults for tests: keys, certificates and a chain of
// records signed the way a client would, with a clock the test controls.
package fixture

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

// Start is the time every fixture begins at.
var Start = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// Env is a vault under construction.
type Env struct {
	T          testing.TB
	Root       *sign.PrivateKey
	Signer     *sign.PrivateKey
	SignerCert *cert.Certificate
	Recips     []*kem.PrivateKey
	RecipCerts []*cert.Certificate
	Policy     *cert.PolicyDoc
	Vault      chain.VaultID
	Now        time.Time
	Records    [][]byte
	Head       chain.Head
}

// New makes a root, a signer, two recipients and a default policy.
func New(t testing.TB) *Env {
	t.Helper()
	e := &Env{T: t, Now: Start}
	var err error
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	e.Root, err = sign.Generate(suite.MLDSA87Ed25519)
	must(err)
	e.Signer, e.SignerCert = e.NewSigner("signer")
	for _, name := range []string{"ops", "escrow"} {
		k, c := e.NewRecipient(name)
		e.Recips = append(e.Recips, k)
		e.RecipCerts = append(e.RecipCerts, c)
	}
	e.Policy, err = cert.NewPolicyDoc(e.Root, 1, e.Now, suite.Default())
	must(err)
	rand.Read(e.Vault[:])
	return e
}

// NewSigner makes a signing key and a certificate for it, valid for a year
// from the fixture's clock.
func (e *Env) NewSigner(subject string) (*sign.PrivateKey, *cert.Certificate) {
	e.T.Helper()
	k, err := sign.Generate(suite.MLDSA65Ed25519)
	if err != nil {
		e.T.Fatal(err)
	}
	c, err := cert.Issue(e.Root, subject, cert.UsageSign, k.Public().Bytes(), e.Now.Add(-time.Hour), e.Now.AddDate(1, 0, 0))
	if err != nil {
		e.T.Fatal(err)
	}
	return k, c
}

// NewSignerFor is NewSigner with a certificate that lasts only d.
func (e *Env) NewSignerFor(subject string, d time.Duration) (*sign.PrivateKey, *cert.Certificate) {
	e.T.Helper()
	k, err := sign.Generate(suite.MLDSA65Ed25519)
	if err != nil {
		e.T.Fatal(err)
	}
	c, err := cert.Issue(e.Root, subject, cert.UsageSign, k.Public().Bytes(), e.Now.Add(-time.Hour), e.Now.Add(d))
	if err != nil {
		e.T.Fatal(err)
	}
	return k, c
}

// NewRecipient makes a recipient key and its certificate.
func (e *Env) NewRecipient(subject string) (*kem.PrivateKey, *cert.Certificate) {
	e.T.Helper()
	k, err := kem.Generate(suite.XWing)
	if err != nil {
		e.T.Fatal(err)
	}
	c, err := cert.Issue(e.Root, subject, cert.UsageRecipient, k.Public().Bytes(), e.Now.Add(-time.Hour), e.Now.AddDate(1, 0, 0))
	if err != nil {
		e.T.Fatal(err)
	}
	return k, c
}

// Genesis writes record 1.
func (e *Env) Genesis() []byte {
	e.T.Helper()
	g := &chain.GenesisBody{Name: "alice's vault", Root: e.Root.Public().Bytes(), Policy: e.Policy, Signer: e.SignerCert, Recipients: e.RecipCerts}
	return e.Append(chain.Genesis, g.Encode())
}

// Append signs the next record with the current signer and adds it.
func (e *Env) Append(kind chain.Kind, body []byte) []byte {
	e.T.Helper()
	return e.AppendAs(kind, body, e.SignerCert, e.Signer)
}

// AppendAs signs the next record with the given certificate and key.
func (e *Env) AppendAs(kind chain.Kind, body []byte, c *cert.Certificate, k *sign.PrivateKey) []byte {
	e.T.Helper()
	rec, err := chain.New(e.Vault, e.Head.Seq+1, e.Head.Hash, e.Now.Unix(), kind, body, c, k)
	if err != nil {
		e.T.Fatal(err)
	}
	raw := rec.Bytes()
	e.Records = append(e.Records, raw)
	e.Head = chain.Head{Seq: rec.Seq, Hash: rec.Hash()}
	return raw
}

// Wait moves the clock on.
func (e *Env) Wait(d time.Duration) { e.Now = e.Now.Add(d) }

// Manifest makes a manifest wrapped to the given recipients, with fake
// wrapped keys: the chain does not open them.
func (e *Env) Manifest(name string, lock time.Duration, to []*cert.Certificate, objects int) *chain.Manifest {
	m := &chain.Manifest{Name: name, AEAD: suite.AES256GCMStream}
	rand.Read(m.ID[:])
	if lock > 0 {
		m.LockUntil = e.Now.Add(lock).Unix()
	}
	for _, c := range to {
		w := make([]byte, 64)
		rand.Read(w)
		m.Wraps = append(m.Wraps, chain.Wrap{Recipient: c.Serial, Wrapped: w})
	}
	for range objects {
		var o chain.Object
		rand.Read(o.Hash[:])
		o.Size = 100
		m.Objects = append(m.Objects, o)
	}
	return m
}

// Backup appends a backup record to the current recipients.
func (e *Env) Backup(name string, lock time.Duration) (*chain.Manifest, []byte) {
	e.T.Helper()
	m := e.Manifest(name, lock, e.RecipCerts, 3)
	return m, e.Append(chain.Backup, m.Encode())
}

// Options are chain options for the fixture: its root, and its clock.
func (e *Env) Options() chain.Options {
	return chain.Options{Root: e.Root.Public(), Now: func() time.Time { return e.Now }}
}

// Verify replays everything so far.
func (e *Env) Verify() (*chain.State, error) { return chain.Verify(e.Records, e.Options()) }

// Revoke has the root revoke a certificate and returns the list.
func (e *Env) Revoke(number uint64, entries ...cert.Entry) *cert.List {
	e.T.Helper()
	l, err := cert.NewList(e.Root, number, e.Now, entries)
	if err != nil {
		e.T.Fatal(err)
	}
	return l
}

// Backup2 builds the next record after the genesis without recording it in
// the fixture's list: for tests that need rival records.
func (e *Env) Backup2(t testing.TB, name string) []byte {
	t.Helper()
	m := e.Manifest(name, 0, e.RecipCerts, 2)
	rec, err := chain.New(e.Vault, e.Head.Seq+1, e.Head.Hash, e.Now.Unix(), chain.Backup, m.Encode(), e.SignerCert, e.Signer)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Bytes()
}
