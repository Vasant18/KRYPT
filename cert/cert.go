// Package cert is KRYPT's trust: certificates the root issues to signing and
// recipient keys, the root's list of revoked certificates, and the root's
// suite policy. X.509 has no standard library support for ML-DSA, so these are
// small canonical structures of KRYPT's own, signed with the composite scheme.
package cert

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

const (
	purposeCert   = "krypt certificate"
	purposeList   = "krypt revocation list"
	purposePolicy = "krypt suite policy"

	version      = 1
	maxSubject   = 128
	maxKey       = 1 << 12
	maxSig       = 1 << 13
	maxEntries   = 1 << 16
	maxSuiteList = 16
)

// ErrValidity is wrapped by Check's error when a certificate is outside its
// validity period, so a caller can tell that apart from a forged one.
var ErrValidity = errors.New("outside its validity period")

// Usage says what a certified key may do.
type Usage uint8

const (
	// UsageSign certifies a key that signs vault records.
	UsageSign Usage = 1
	// UsageRecipient certifies a key that backup keys are wrapped to.
	UsageRecipient Usage = 2
)

func (u Usage) String() string {
	switch u {
	case UsageSign:
		return "sign"
	case UsageRecipient:
		return "recipient"
	}
	return fmt.Sprintf("usage(%d)", uint8(u))
}

// Serial names a certificate.
type Serial [16]byte

func (s Serial) String() string { return hex.EncodeToString(s[:]) }

// ParseSerial reads a serial from its hex text.
func ParseSerial(s string) (Serial, error) {
	var out Serial
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(out) {
		return out, errors.New("cert: a serial is 32 hex digits")
	}
	copy(out[:], b)
	return out, nil
}

// Certificate binds a public key to a subject and a use, under the root's
// signature.
type Certificate struct {
	Serial    Serial
	Subject   string
	Usage     Usage
	NotBefore int64 // Unix seconds
	NotAfter  int64
	Issuer    sign.KeyID
	Key       []byte // the public key's encoding
	Sig       []byte

	tbs []byte
}

func validSubject(s string) error {
	if s == "" || len(s) > maxSubject || !utf8.ValidString(s) {
		return fmt.Errorf("cert: a subject is 1 to %d bytes of UTF-8", maxSubject)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("cert: a subject has a control character")
		}
	}
	return nil
}

func checkKey(u Usage, key []byte) (suite.Sig, suite.KEM, error) {
	switch u {
	case UsageSign:
		k, err := sign.ParsePublicKey(key)
		if err != nil {
			return 0, 0, err
		}
		return k.Scheme, 0, nil
	case UsageRecipient:
		k, err := kem.ParsePublicKey(key)
		if err != nil {
			return 0, 0, err
		}
		return 0, k.Scheme, nil
	}
	return 0, 0, fmt.Errorf("cert: unknown usage %d", uint8(u))
}

func (c *Certificate) tbsBytes() []byte {
	var w wire.Writer
	w.U8(version)
	w.Raw(c.Serial[:])
	w.String(c.Subject)
	w.U8(uint8(c.Usage))
	w.I64(c.NotBefore)
	w.I64(c.NotAfter)
	w.Raw(c.Issuer[:])
	w.Var(c.Key)
	return w.Bytes()
}

// Issue certifies key (a sign.PublicKey or kem.PublicKey encoding) for usage.
func Issue(root *sign.PrivateKey, subject string, usage Usage, key []byte, notBefore, notAfter time.Time) (*Certificate, error) {
	if err := validSubject(subject); err != nil {
		return nil, err
	}
	if !notBefore.Before(notAfter) {
		return nil, errors.New("cert: the certificate must end after it begins")
	}
	if _, _, err := checkKey(usage, key); err != nil {
		return nil, err
	}
	c := &Certificate{Subject: subject, Usage: usage, NotBefore: notBefore.Unix(), NotAfter: notAfter.Unix(),
		Issuer: root.Public().ID(), Key: key}
	if _, err := io.ReadFull(rand.Reader, c.Serial[:]); err != nil {
		return nil, err
	}
	c.tbs = c.tbsBytes()
	sig, err := root.Sign(purposeCert, c.tbs)
	if err != nil {
		return nil, err
	}
	c.Sig = sig
	return c, nil
}

// Bytes is the certificate's canonical encoding.
func (c *Certificate) Bytes() []byte {
	var w wire.Writer
	w.Var(c.tbs)
	w.Var(c.Sig)
	return w.Bytes()
}

// Parse reads a certificate. It checks the encoding only, not the signature.
func Parse(b []byte) (*Certificate, error) {
	r := wire.NewReader(b)
	tbs := r.Var(maxKey + 1024)
	sig := r.Var(maxSig)
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("cert: %w", err)
	}
	t := wire.NewReader(tbs)
	c := &Certificate{tbs: tbs, Sig: sig}
	if v := t.U8(); t.Err() == nil && v != version {
		return nil, fmt.Errorf("cert: unknown version %d", v)
	}
	copy(c.Serial[:], t.Raw(16))
	c.Subject = t.String(maxSubject)
	c.Usage = Usage(t.U8())
	c.NotBefore = t.I64()
	c.NotAfter = t.I64()
	copy(c.Issuer[:], t.Raw(16))
	c.Key = t.Var(maxKey)
	if err := t.End(); err != nil {
		return nil, fmt.Errorf("cert: %w", err)
	}
	if err := validSubject(c.Subject); err != nil {
		return nil, err
	}
	if c.NotBefore >= c.NotAfter {
		return nil, errors.New("cert: the certificate ends before it begins")
	}
	if _, _, err := checkKey(c.Usage, c.Key); err != nil {
		return nil, err
	}
	return c, nil
}

// SigningKey is the certified key of a signing certificate.
func (c *Certificate) SigningKey() (*sign.PublicKey, error) {
	if c.Usage != UsageSign {
		return nil, fmt.Errorf("cert: %s is a %s certificate, not a signing one", c.Serial, c.Usage)
	}
	return sign.ParsePublicKey(c.Key)
}

// RecipientKey is the certified key of a recipient certificate.
func (c *Certificate) RecipientKey() (*kem.PublicKey, error) {
	if c.Usage != UsageRecipient {
		return nil, fmt.Errorf("cert: %s is a %s certificate, not a recipient one", c.Serial, c.Usage)
	}
	return kem.ParsePublicKey(c.Key)
}

// Check says whether the root issued the certificate, the schemes it uses are
// accepted, and it is in its validity period at the given time. Revocation is
// the caller's to check: it depends on where in a vault's history the
// certificate is used.
func (c *Certificate) Check(root *sign.PublicKey, pol suite.Policy, at time.Time) error {
	if c.Issuer != root.ID() {
		return fmt.Errorf("cert: %s was not issued by this root", c.Serial)
	}
	if err := pol.Sig(root.Scheme); err != nil {
		return err
	}
	if err := root.Verify(purposeCert, c.tbs, c.Sig); err != nil {
		return fmt.Errorf("cert: %s: %w", c.Serial, err)
	}
	if t := at.Unix(); t < c.NotBefore || t > c.NotAfter {
		return fmt.Errorf("cert: %s is not valid at %s: %w", c.Serial, at.UTC().Format(time.RFC3339), ErrValidity)
	}
	s, k, err := checkKey(c.Usage, c.Key)
	if err != nil {
		return err
	}
	if c.Usage == UsageSign {
		return pol.Sig(s)
	}
	return pol.KEM(k)
}

// Reason says why a certificate was revoked.
type Reason uint8

const (
	// Retired: the key is withdrawn in good order.
	Retired Reason = 1
	// Compromised: the key may be in someone else's hands.
	Compromised Reason = 2
)

func (r Reason) String() string {
	switch r {
	case Retired:
		return "retired"
	case Compromised:
		return "compromised"
	}
	return fmt.Sprintf("reason(%d)", uint8(r))
}

// Entry revokes one certificate for every vault record from sequence number
// From on. Records before it stay trusted.
type Entry struct {
	Serial Serial
	Reason Reason
	From   uint64
}

// List is the root's signed list of revocations. Its number rises with every
// list, and a later list only ever adds entries or makes one stricter.
type List struct {
	Number  uint64
	Time    int64
	Entries []Entry // by serial, ascending
	Sig     []byte

	tbs []byte
}

func (l *List) tbsBytes() []byte {
	var w wire.Writer
	w.U8(version)
	w.U64(l.Number)
	w.I64(l.Time)
	w.U32(uint32(len(l.Entries)))
	for _, e := range l.Entries {
		w.Raw(e.Serial[:])
		w.U8(uint8(e.Reason))
		w.U64(e.From)
	}
	return w.Bytes()
}

func lessSerial(a, b Serial) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func checkEntry(e Entry) error {
	if e.Reason != Retired && e.Reason != Compromised {
		return fmt.Errorf("cert: %s has an unknown reason", e.Serial)
	}
	if e.From == 0 {
		return fmt.Errorf("cert: %s is revoked from record 0; records start at 1", e.Serial)
	}
	return nil
}

// NewList signs a list. Entries may be in any order, with each serial once.
func NewList(root *sign.PrivateKey, number uint64, now time.Time, entries []Entry) (*List, error) {
	if number == 0 {
		return nil, errors.New("cert: lists are numbered from 1")
	}
	l := &List{Number: number, Time: now.Unix(), Entries: append([]Entry(nil), entries...)}
	slices.SortFunc(l.Entries, func(a, b Entry) int { return lessSerial(a.Serial, b.Serial) })
	for i, e := range l.Entries {
		if err := checkEntry(e); err != nil {
			return nil, err
		}
		if i > 0 && l.Entries[i-1].Serial == e.Serial {
			return nil, fmt.Errorf("cert: %s is listed twice", e.Serial)
		}
	}
	l.tbs = l.tbsBytes()
	sig, err := root.Sign(purposeList, l.tbs)
	if err != nil {
		return nil, err
	}
	l.Sig = sig
	return l, nil
}

// Bytes is the list's canonical encoding.
func (l *List) Bytes() []byte {
	var w wire.Writer
	w.Var(l.tbs)
	w.Var(l.Sig)
	return w.Bytes()
}

// ParseList reads a list. It checks the encoding, not the signature.
func ParseList(b []byte) (*List, error) {
	r := wire.NewReader(b)
	tbs := r.Var(maxEntries*33 + 64)
	sig := r.Var(maxSig)
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("cert: revocation list: %w", err)
	}
	t := wire.NewReader(tbs)
	l := &List{tbs: tbs, Sig: sig}
	if v := t.U8(); t.Err() == nil && v != version {
		return nil, fmt.Errorf("cert: revocation list: unknown version %d", v)
	}
	l.Number = t.U64()
	l.Time = t.I64()
	n := t.Count(maxEntries)
	for range n {
		var e Entry
		copy(e.Serial[:], t.Raw(16))
		e.Reason = Reason(t.U8())
		e.From = t.U64()
		if t.Err() != nil {
			break
		}
		if err := checkEntry(e); err != nil {
			return nil, err
		}
		if k := len(l.Entries); k > 0 && lessSerial(l.Entries[k-1].Serial, e.Serial) >= 0 {
			return nil, errors.New("cert: revocation list entries are not in order")
		}
		l.Entries = append(l.Entries, e)
	}
	if err := t.End(); err != nil {
		return nil, fmt.Errorf("cert: revocation list: %w", err)
	}
	if l.Number == 0 {
		return nil, errors.New("cert: revocation list number 0")
	}
	return l, nil
}

// Check verifies the root's signature on the list.
func (l *List) Check(root *sign.PublicKey, pol suite.Policy) error {
	if err := pol.Sig(root.Scheme); err != nil {
		return err
	}
	if err := root.Verify(purposeList, l.tbs, l.Sig); err != nil {
		return fmt.Errorf("cert: revocation list %d: %w", l.Number, err)
	}
	return nil
}

// Find returns the entry for a certificate.
func (l *List) Find(s Serial) (Entry, bool) {
	for _, e := range l.Entries {
		if e.Serial == s {
			return e, true
		}
	}
	return Entry{}, false
}

// Extends checks that l is a valid successor of old: a higher number, with
// every entry of old still there and no weaker.
func (l *List) Extends(old *List) error {
	if old == nil {
		return nil
	}
	if l.Number <= old.Number {
		return fmt.Errorf("cert: revocation list %d does not follow list %d", l.Number, old.Number)
	}
	for _, o := range old.Entries {
		e, ok := l.Find(o.Serial)
		if !ok {
			return fmt.Errorf("cert: revocation list %d drops the entry for %s", l.Number, o.Serial)
		}
		if e.From > o.From || e.Reason < o.Reason {
			return fmt.Errorf("cert: revocation list %d weakens the entry for %s", l.Number, o.Serial)
		}
	}
	return nil
}

// Revocations is what is known to be revoked, from any number of lists: for
// each certificate the strictest entry.
type Revocations map[Serial]Entry

// Clone copies the revocations.
func (r Revocations) Clone() Revocations {
	out := make(Revocations, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

// Add merges a list in.
func (r Revocations) Add(l *List) {
	for _, e := range l.Entries {
		r.AddEntry(e)
	}
}

// AddEntry merges one entry in, keeping the strictest of it and any entry
// already there.
func (r Revocations) AddEntry(e Entry) {
	if old, ok := r[e.Serial]; ok {
		e.From = min(e.From, old.From)
		e.Reason = max(e.Reason, old.Reason)
	}
	r[e.Serial] = e
}

// Covers says whether the certificate may not sign (or be used in) the record
// with this sequence number.
func (r Revocations) Covers(s Serial, seq uint64) (Entry, bool) {
	e, ok := r[s]
	return e, ok && seq >= e.From
}

// PolicyDoc is the root's signed statement of which algorithms a vault accepts.
type PolicyDoc struct {
	Number uint64
	Time   int64
	Policy suite.Policy
	Sig    []byte

	tbs []byte
}

func (d *PolicyDoc) tbsBytes() []byte {
	var w wire.Writer
	w.U8(version)
	w.U64(d.Number)
	w.I64(d.Time)
	w.U32(uint32(len(d.Policy.Sigs)))
	for _, s := range d.Policy.Sigs {
		w.U16(uint16(s))
	}
	w.U32(uint32(len(d.Policy.KEMs)))
	for _, k := range d.Policy.KEMs {
		w.U16(uint16(k))
	}
	w.U32(uint32(len(d.Policy.AEADs)))
	for _, a := range d.Policy.AEADs {
		w.U16(uint16(a))
	}
	return w.Bytes()
}

// NewPolicyDoc signs a policy.
func NewPolicyDoc(root *sign.PrivateKey, number uint64, now time.Time, p suite.Policy) (*PolicyDoc, error) {
	if number == 0 {
		return nil, errors.New("cert: policies are numbered from 1")
	}
	if len(p.Sigs) == 0 || len(p.KEMs) == 0 || len(p.AEADs) == 0 {
		return nil, errors.New("cert: a policy must accept at least one signature scheme, key encapsulation and cipher")
	}
	d := &PolicyDoc{Number: number, Time: now.Unix(), Policy: p}
	d.tbs = d.tbsBytes()
	sig, err := root.Sign(purposePolicy, d.tbs)
	if err != nil {
		return nil, err
	}
	d.Sig = sig
	return d, nil
}

// Bytes is the policy's canonical encoding.
func (d *PolicyDoc) Bytes() []byte {
	var w wire.Writer
	w.Var(d.tbs)
	w.Var(d.Sig)
	return w.Bytes()
}

// ParsePolicyDoc reads a policy. It checks the encoding, not the signature.
func ParsePolicyDoc(b []byte) (*PolicyDoc, error) {
	r := wire.NewReader(b)
	tbs := r.Var(1 << 10)
	sig := r.Var(maxSig)
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("cert: policy: %w", err)
	}
	t := wire.NewReader(tbs)
	d := &PolicyDoc{tbs: tbs, Sig: sig}
	if v := t.U8(); t.Err() == nil && v != version {
		return nil, fmt.Errorf("cert: policy: unknown version %d", v)
	}
	d.Number = t.U64()
	d.Time = t.I64()
	for range t.Count(maxSuiteList) {
		d.Policy.Sigs = append(d.Policy.Sigs, suite.Sig(t.U16()))
	}
	for range t.Count(maxSuiteList) {
		d.Policy.KEMs = append(d.Policy.KEMs, suite.KEM(t.U16()))
	}
	for range t.Count(maxSuiteList) {
		d.Policy.AEADs = append(d.Policy.AEADs, suite.AEAD(t.U16()))
	}
	if err := t.End(); err != nil {
		return nil, fmt.Errorf("cert: policy: %w", err)
	}
	if d.Number == 0 || len(d.Policy.Sigs) == 0 || len(d.Policy.KEMs) == 0 || len(d.Policy.AEADs) == 0 {
		return nil, errors.New("cert: a policy must have a number and accept at least one of each kind")
	}
	if !distinct(d.Policy.Sigs) || !distinct(d.Policy.KEMs) || !distinct(d.Policy.AEADs) {
		return nil, errors.New("cert: a policy lists a scheme twice")
	}
	return d, nil
}

func distinct[T comparable](xs []T) bool {
	seen := map[T]bool{}
	for _, x := range xs {
		if seen[x] {
			return false
		}
		seen[x] = true
	}
	return true
}

// Check verifies the root's signature on the policy.
func (d *PolicyDoc) Check(root *sign.PublicKey, verifier suite.Policy) error {
	if err := verifier.Sig(root.Scheme); err != nil {
		return err
	}
	if err := root.Verify(purposePolicy, d.tbs, d.Sig); err != nil {
		return fmt.Errorf("cert: policy %d: %w", d.Number, err)
	}
	return nil
}
