package chain

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

// Clock skew allowed between a record's time and the verifier's clock.
const skew = 10 * time.Minute

var (
	// ErrRollback means the chain is shorter than a head already seen.
	ErrRollback = errors.New("chain: the vault shows an older head than one seen before (rolled back)")
	// ErrFork means the chain has another record where one was already seen.
	ErrFork = errors.New("chain: the vault has a different record than the one seen before (forked)")
	// ErrRoot means the genesis record names a different root than the pinned one.
	ErrRoot = errors.New("chain: the vault's root is not the one this client trusts")
	// ErrOutOfOrder means a record is not the next one.
	ErrOutOfOrder = errors.New("chain: the record does not follow the head")
)

// Head is the newest record of a chain.
type Head struct {
	Seq  uint64
	Hash Hash
}

// Options say how to verify.
type Options struct {
	// Root is the root key to trust. When nil the genesis record's root is
	// trusted: for a server, which has nothing else to go on.
	Root *sign.PublicKey
	// Policy is what this verifier accepts; the zero value is suite.Default.
	Policy suite.Policy
	// Revocations are lists known from outside the chain.
	Revocations []*cert.List
	// Known are revocations a client verified earlier and kept: entries that
	// need no signature check now, because the client's own record is what
	// is trusted.
	Known cert.Revocations
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Remembered is the newest head verified before: the chain must still
	// contain it.
	Remembered *Head
	// Until stops verification after this record; 0 for all.
	Until uint64
}

func (o Options) verifier() suite.Policy {
	if len(o.Policy.Sigs) == 0 && len(o.Policy.KEMs) == 0 && len(o.Policy.AEADs) == 0 {
		return suite.Default()
	}
	return o.Policy
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// BackupEntry is a backup as the chain gives it.
type BackupEntry struct {
	Manifest   *Manifest
	Seq        uint64
	Time       int64
	Wraps      map[cert.Serial][]byte // the data key sealed to each recipient
	Deleted    bool
	DeletedSeq uint64
}

// Untrusted is a record that links into the chain but is not trusted: it
// changed nothing.
type Untrusted struct {
	Seq uint64
	Why string
}

// Summary is one record's line in a vault's listing.
type Summary struct {
	Seq     uint64
	Kind    Kind
	Time    int64
	Hash    Hash
	Signer  cert.Serial
	Trusted bool
	Why     string
}

// State is what replaying a chain gives.
type State struct {
	Vault       VaultID
	Name        string
	Root        *sign.PublicKey
	PolicyDoc   *cert.PolicyDoc
	Signer      *cert.Certificate
	Recipients  []*cert.Certificate
	Certs       map[cert.Serial]*cert.Certificate // recipient certificates seen
	Signers     map[cert.Serial]*cert.Certificate // signing certificates installed
	Backups     map[BackupID]*BackupEntry
	Order       []BackupID
	Revocations cert.Revocations
	Lists       []*cert.List // every list the root signed that was seen, from the chain or outside
	Head        Head
	HeadTime    int64
	Hashes      []Hash // Hashes[i] is the hash of record i+1
	Records     []Summary
	Untrusted   []Untrusted

	opts    Options
	early   []*cert.List
	objects map[[32]byte]BackupID // every object any trusted backup ever listed
}

// NewState starts an empty state.
func NewState(o Options) *State {
	return &State{opts: o, Certs: map[cert.Serial]*cert.Certificate{}, Signers: map[cert.Serial]*cert.Certificate{},
		Backups: map[BackupID]*BackupEntry{}, Revocations: cert.Revocations{}, objects: map[[32]byte]BackupID{}}
}

// Effective is what the vault accepts at the head: this verifier's policy
// narrowed by the vault's own.
func (s *State) Effective() suite.Policy {
	if s.PolicyDoc == nil {
		return s.opts.verifier()
	}
	return s.opts.verifier().Intersect(s.PolicyDoc.Policy)
}

// ctx is what the checks of one record share.
type ctx struct {
	eff  suite.Policy
	at   time.Time
	revs cert.Revocations // what is revoked, counting the list this record carries
	// listBad is set when the record carries a revocation list the root did
	// not sign.
	listBad bool
}

// Unreferenced returns those of the objects that no live backup lists: the
// ones that may be freed after a delete. A backup's own deletion is applied
// before this is asked.
func (s *State) Unreferenced(objects []Object) []Object {
	live := map[[32]byte]bool{}
	for _, b := range s.Backups {
		if b.Deleted {
			continue
		}
		for _, o := range b.Manifest.Objects {
			live[o.Hash] = true
		}
	}
	var out []Object
	for _, o := range objects {
		if !live[o.Hash] {
			out = append(out, o)
		}
	}
	return out
}

// Prepared is a record that passed its checks, not yet part of the state.
type Prepared struct {
	Rec *Record
	// Untrusted says why the record is not trusted, when it is not. A
	// server refuses such a record; a client lists it.
	Untrusted string

	commit func(*State)
}

// Commit makes the record part of the state.
func (p *Prepared) Commit(s *State) {
	p.commit(s)
	s.Head = Head{p.Rec.Seq, p.Rec.Hash()}
	s.HeadTime = p.Rec.Time
	s.Hashes = append(s.Hashes, p.Rec.Hash())
	sum := Summary{Seq: p.Rec.Seq, Kind: p.Rec.Kind, Time: p.Rec.Time, Hash: p.Rec.Hash(), Signer: p.Rec.Signer, Trusted: p.Untrusted == ""}
	if p.Untrusted != "" {
		sum.Why = p.Untrusted
		s.Untrusted = append(s.Untrusted, Untrusted{p.Rec.Seq, p.Untrusted})
	}
	s.Records = append(s.Records, sum)
}

// Apply prepares and commits a record. A record that cannot be applied at all
// is an error; one that is not trusted is applied without effect and reported.
func (s *State) Apply(raw []byte) (*Record, string, error) {
	p, err := s.Prepare(raw)
	if err != nil {
		return nil, "", err
	}
	p.Commit(s)
	return p.Rec, p.Untrusted, nil
}

func hard(format string, a ...any) error { return fmt.Errorf("chain: "+format, a...) }

// Prepare checks a record against the state and changes nothing.
func (s *State) Prepare(raw []byte) (*Prepared, error) {
	rec, err := ParseRecord(raw)
	if err != nil {
		return nil, err
	}
	if s.Head.Seq == 0 {
		return s.prepareGenesis(rec)
	}
	if rec.Kind == Genesis {
		return nil, hard("record %d: a vault has one genesis record", rec.Seq)
	}
	if rec.Vault != s.Vault {
		return nil, hard("record %d belongs to vault %s, not %s", rec.Seq, rec.Vault, s.Vault)
	}
	if rec.Seq != s.Head.Seq+1 || rec.Prev != s.Head.Hash {
		return nil, fmt.Errorf("%w: record %d after head %d", ErrOutOfOrder, rec.Seq, s.Head.Seq)
	}
	if rec.Time < s.HeadTime {
		return nil, hard("record %d is dated before record %d", rec.Seq, rec.Seq-1)
	}
	if rec.Time > s.opts.now().Add(skew).Unix() {
		return nil, hard("record %d is dated in the future", rec.Seq)
	}
	eff := s.Effective()
	at := time.Unix(rec.Time, 0)

	// A list the root signed counts whoever carried it: it only ever adds
	// revocations. A signer record may carry one to justify a takeover.
	var list *cert.List
	switch rec.Kind {
	case Revocation:
		if l, err := DecodeList(rec.Body); err == nil {
			list = l
		}
	case Signer:
		if _, l, err := DecodeSigner(rec.Body); err == nil {
			list = l
		}
	}
	listBad := false
	if list != nil && list.Check(s.Root, s.opts.verifier()) != nil {
		list, listBad = nil, true
	}
	revs := s.Revocations
	if list != nil {
		revs = revs.Clone()
		revs.Add(list)
	}
	cx := &ctx{eff: eff, at: at, revs: revs, listBad: listBad}

	// Who signed it.
	var signerCert *cert.Certificate
	var untrusted string
	var takeover *cert.Certificate
	switch known := s.Signers[rec.Signer]; {
	case known != nil && known.Serial == s.Signer.Serial:
		signerCert = known
	case known != nil:
		signerCert = known
		untrusted = fmt.Sprintf("signed by certificate %s, which was handed over from", known.Serial)
	case rec.Kind == Signer:
		// The only way in for a certificate the vault does not know: a
		// takeover, when the current signer is revoked.
		c, _, err := DecodeSigner(rec.Body)
		if err != nil || c.Serial != rec.Signer {
			return nil, hard("record %d is signed by a certificate the vault does not know", rec.Seq)
		}
		if _, revoked := revs.Covers(s.Signer.Serial, rec.Seq); !revoked {
			return nil, hard("record %d is signed by a certificate the vault does not know", rec.Seq)
		}
		signerCert, takeover = c, c
	default:
		return nil, hard("record %d is signed by a certificate the vault does not know", rec.Seq)
	}
	if err := signerCert.Check(s.Root, eff, at); err != nil {
		if !errors.Is(err, cert.ErrValidity) {
			return nil, hard("record %d: %w", rec.Seq, err)
		}
		if untrusted == "" {
			untrusted = err.Error()
		}
	}
	key, err := signerCert.SigningKey()
	if err != nil {
		return nil, hard("record %d: %w", rec.Seq, err)
	}
	if err := key.Verify(purposeRecord, rec.tbs, rec.Sig); err != nil {
		return nil, hard("record %d: %w", rec.Seq, err)
	}
	if e, revoked := revs.Covers(signerCert.Serial, rec.Seq); revoked && untrusted == "" {
		untrusted = fmt.Sprintf("signed by certificate %s, revoked as %s from record %d", signerCert.Serial, e.Reason, e.From)
	}

	effects, why := s.prepareBody(rec, cx, takeover)
	if untrusted == "" {
		untrusted = why
	}
	p := &Prepared{Rec: rec, Untrusted: untrusted}
	p.commit = func(s *State) {
		if list != nil {
			s.Revocations.Add(list)
			s.Lists = append(s.Lists, list)
		}
		if untrusted == "" && effects != nil {
			effects(s)
		}
	}
	return p, nil
}

func (s *State) prepareGenesis(rec *Record) (*Prepared, error) {
	if rec.Kind != Genesis || rec.Seq != 1 || rec.Prev != (Hash{}) {
		return nil, fmt.Errorf("%w: a vault starts with a genesis record numbered 1", ErrOutOfOrder)
	}
	g, err := DecodeGenesis(rec.Body)
	if err != nil {
		return nil, err
	}
	root, err := sign.ParsePublicKey(g.Root)
	if err != nil {
		return nil, hard("genesis: %w", err)
	}
	if s.opts.Root != nil && !s.opts.Root.Equal(root) {
		return nil, ErrRoot
	}
	verifier := s.opts.verifier()
	if err := g.Policy.Check(root, verifier); err != nil {
		return nil, hard("genesis: %w", err)
	}
	eff := verifier.Intersect(g.Policy.Policy)
	if len(eff.Sigs) == 0 || len(eff.KEMs) == 0 || len(eff.AEADs) == 0 {
		return nil, hard("genesis: this verifier accepts none of the vault's algorithms of some kind")
	}
	if rec.Time > s.opts.now().Add(skew).Unix() {
		return nil, hard("genesis is dated in the future")
	}
	at := time.Unix(rec.Time, 0)
	if g.Signer.Usage != cert.UsageSign || g.Signer.Serial != rec.Signer {
		return nil, hard("genesis is not signed by its own signing certificate")
	}
	if err := g.Signer.Check(root, eff, at); err != nil {
		return nil, hard("genesis: %w", err)
	}
	key, err := g.Signer.SigningKey()
	if err != nil {
		return nil, hard("genesis: %w", err)
	}
	if err := key.Verify(purposeRecord, rec.tbs, rec.Sig); err != nil {
		return nil, hard("genesis: %w", err)
	}
	if err := checkRecipientSet(g.Recipients, root, eff, at); err != nil {
		return nil, hard("genesis: %w", err)
	}
	if g.Name == "" {
		return nil, hard("genesis: a vault needs a name")
	}
	var known []*cert.List
	for _, l := range append(append([]*cert.List(nil), s.opts.Revocations...), s.early...) {
		if err := l.Check(root, verifier); err != nil {
			return nil, hard("a revocation list known from outside: %w", err)
		}
		known = append(known, l)
	}
	p := &Prepared{Rec: rec}
	p.commit = func(s *State) {
		s.Vault, s.Name, s.Root, s.PolicyDoc = rec.Vault, g.Name, root, g.Policy
		s.Signer = g.Signer
		s.Signers[g.Signer.Serial] = g.Signer
		s.Recipients = g.Recipients
		for _, c := range g.Recipients {
			s.Certs[c.Serial] = c
		}
		for _, l := range known {
			s.Revocations.Add(l)
			s.Lists = append(s.Lists, l)
		}
		for _, e := range s.opts.Known {
			s.Revocations.AddEntry(e)
		}
	}
	return p, nil
}

func checkRecipientSet(cs []*cert.Certificate, root *sign.PublicKey, eff suite.Policy, at time.Time) error {
	if len(cs) == 0 || len(cs) > maxRecipients {
		return fmt.Errorf("a vault needs 1 to %d recipients", maxRecipients)
	}
	seen := map[cert.Serial]bool{}
	for _, c := range cs {
		if c.Usage != cert.UsageRecipient {
			return fmt.Errorf("%s is not a recipient certificate", c.Serial)
		}
		if seen[c.Serial] {
			return fmt.Errorf("recipient %s is listed twice", c.Serial)
		}
		seen[c.Serial] = true
		if err := c.Check(root, eff, at); err != nil {
			return err
		}
	}
	return nil
}

// prepareBody checks what a record says against the state. It returns the
// change to make, and why the record is not to be trusted, when it is not.
// Only a record that cannot be told from a mistake of the format is an error.
func (s *State) prepareBody(rec *Record, cx *ctx, takeover *cert.Certificate) (func(*State), string) {
	eff, at := cx.eff, cx.at
	bad := func(format string, a ...any) (func(*State), string) { return nil, fmt.Sprintf(format, a...) }
	switch rec.Kind {
	case Backup:
		m, err := DecodeManifest(rec.Body)
		if err != nil {
			return bad("%v", err)
		}
		if _, dup := s.Backups[m.ID]; dup {
			return bad("backup %s is already in the vault", m.ID)
		}
		if err := eff.AEAD(m.AEAD); err != nil {
			return bad("%v", err)
		}
		if len(m.Objects) == 0 {
			return bad("a backup has at least its file tree")
		}
		if m.LockUntil != 0 && m.LockUntil < rec.Time {
			return bad("the retention lock ends before the backup begins")
		}
		if len(m.Wraps) == 0 {
			return bad("a backup is wrapped to at least one recipient")
		}
		current := map[cert.Serial]*cert.Certificate{}
		for _, c := range s.Recipients {
			current[c.Serial] = c
		}
		seen := map[cert.Serial]bool{}
		for _, w := range m.Wraps {
			c := current[w.Recipient]
			if c == nil || seen[w.Recipient] {
				return bad("the key is wrapped to %s, which is not one of the current recipients, or twice", w.Recipient)
			}
			seen[w.Recipient] = true
			if why := s.recipientWhy(c, rec.Seq, cx); why != "" {
				return bad("%s", why)
			}
		}
		hashes := map[[32]byte]bool{}
		for _, o := range m.Objects {
			if hashes[o.Hash] {
				return bad("an object is listed twice")
			}
			hashes[o.Hash] = true
			// Objects are named by their ciphertext and a client makes fresh
			// ones for every backup: an overlap is an attempt to have one
			// backup's deletion destroy another's data.
			if owner, taken := s.objects[o.Hash]; taken {
				return bad("the object %x is already listed by backup %s", o.Hash[:6], owner)
			}
		}
		return func(s *State) {
			for _, o := range m.Objects {
				s.objects[o.Hash] = m.ID
			}
			b := &BackupEntry{Manifest: m, Seq: rec.Seq, Time: rec.Time, Wraps: map[cert.Serial][]byte{}}
			for _, w := range m.Wraps {
				b.Wraps[w.Recipient] = w.Wrapped
			}
			s.Backups[m.ID] = b
			s.Order = append(s.Order, m.ID)
		}, ""

	case Rewrap:
		b, err := DecodeRewrap(rec.Body)
		if err != nil {
			return bad("%v", err)
		}
		c, why := s.knownOrNewRecipient(b.Recipient, rec.Seq, cx)
		if why != "" {
			return bad("%s", why)
		}
		if len(b.Items) == 0 {
			return bad("a rewrap names no backup")
		}
		seen := map[BackupID]bool{}
		for _, it := range b.Items {
			bk := s.Backups[it.Backup]
			switch {
			case bk == nil || bk.Deleted:
				return bad("backup %s is not in the vault, or was deleted", it.Backup)
			case seen[it.Backup]:
				return bad("backup %s is named twice", it.Backup)
			case bk.Wraps[c.Serial] != nil:
				return bad("backup %s is already wrapped to %s", it.Backup, c.Serial)
			case len(it.Wrapped) == 0:
				return bad("an empty wrapped key")
			}
			seen[it.Backup] = true
		}
		return func(s *State) {
			s.Certs[c.Serial] = c
			for _, it := range b.Items {
				s.Backups[it.Backup].Wraps[c.Serial] = it.Wrapped
			}
		}, ""

	case Recipients:
		cs, err := DecodeRecipients(rec.Body)
		if err != nil {
			return bad("%v", err)
		}
		if len(cs) == 0 || len(cs) > maxRecipients {
			return bad("a vault needs 1 to %d recipients", maxRecipients)
		}
		seen := map[cert.Serial]bool{}
		resolved := make([]*cert.Certificate, len(cs))
		for i, c := range cs {
			if seen[c.Serial] {
				return bad("recipient %s is listed twice", c.Serial)
			}
			seen[c.Serial] = true
			r, why := s.knownOrNewRecipient(c, rec.Seq, cx)
			if why != "" {
				return bad("%s", why)
			}
			resolved[i] = r
		}
		return func(s *State) {
			for _, c := range resolved {
				s.Certs[c.Serial] = c
			}
			s.Recipients = resolved
		}, ""

	case Signer:
		c := takeover
		if c == nil {
			var err error
			if c, _, err = DecodeSigner(rec.Body); err != nil {
				return bad("%v", err)
			}
		}
		if cx.listBad {
			return bad("the revocation list this record carries is not signed by the vault's root")
		}
		if c.Usage != cert.UsageSign {
			return bad("%s is not a signing certificate", c.Serial)
		}
		if s.Signers[c.Serial] != nil {
			return bad("certificate %s was installed before", c.Serial)
		}
		if err := c.Check(s.Root, eff, at); err != nil {
			return bad("%v", err)
		}
		if e, revoked := cx.revs.Covers(c.Serial, rec.Seq); revoked {
			return bad("certificate %s is revoked as %s from record %d", c.Serial, e.Reason, e.From)
		}
		return func(s *State) {
			s.Signer = c
			s.Signers[c.Serial] = c
		}, ""

	case Revocation:
		// Its list was merged in Prepare, if the root signed it.
		if _, err := DecodeList(rec.Body); err != nil {
			return bad("%v", err)
		}
		if cx.listBad {
			return bad("the revocation list is not signed by the vault's root")
		}
		return nil, ""

	case Delete:
		ids, err := DecodeDelete(rec.Body)
		if err != nil {
			return bad("%v", err)
		}
		seen := map[BackupID]bool{}
		for _, id := range ids {
			b := s.Backups[id]
			switch {
			case b == nil || b.Deleted:
				return bad("backup %s is not in the vault, or was deleted already", id)
			case seen[id]:
				return bad("backup %s is named twice", id)
			case b.Manifest.LockUntil > rec.Time:
				return bad("backup %s is locked until %s", id, time.Unix(b.Manifest.LockUntil, 0).UTC().Format(time.RFC3339))
			}
			seen[id] = true
		}
		return func(s *State) {
			for _, id := range ids {
				b := s.Backups[id]
				b.Deleted, b.DeletedSeq = true, rec.Seq
			}
		}, ""

	case Policy:
		d, err := DecodePolicy(rec.Body)
		if err != nil {
			return bad("%v", err)
		}
		if err := d.Check(s.Root, s.opts.verifier()); err != nil {
			return bad("%v", err)
		}
		if d.Number <= s.PolicyDoc.Number {
			return bad("policy %d does not follow policy %d", d.Number, s.PolicyDoc.Number)
		}
		return func(s *State) { s.PolicyDoc = d }, ""
	}
	return bad("unknown kind")
}

// recipientWhy says why a recipient certificate cannot take wrapped keys at
// this record, or "" when it can.
func (s *State) recipientWhy(c *cert.Certificate, seq uint64, cx *ctx) string {
	if err := c.Check(s.Root, cx.eff, cx.at); err != nil {
		return err.Error()
	}
	if e, revoked := cx.revs.Covers(c.Serial, seq); revoked {
		return fmt.Sprintf("recipient %s is revoked as %s from record %d", c.Serial, e.Reason, e.From)
	}
	return ""
}

// knownOrNewRecipient resolves a certificate named in a record: one the vault
// knows must be the same bytes, and a new one must be valid.
func (s *State) knownOrNewRecipient(c *cert.Certificate, seq uint64, cx *ctx) (*cert.Certificate, string) {
	if c.Usage != cert.UsageRecipient {
		return nil, fmt.Sprintf("%s is not a recipient certificate", c.Serial)
	}
	if old := s.Certs[c.Serial]; old != nil && !bytes.Equal(old.Bytes(), c.Bytes()) {
		return nil, fmt.Sprintf("certificate %s differs from the one the vault knows", c.Serial)
	}
	if why := s.recipientWhy(c, seq, cx); why != "" {
		return nil, why
	}
	return c, ""
}

// Verify replays records from the first, and returns the state. On a hard
// error the state is what verified before it, with the error.
func Verify(records [][]byte, o Options) (*State, error) {
	s := NewState(o)
	if len(records) > 0 {
		s.early = earlyLists(records, o)
	}
	for _, raw := range records {
		if o.Until != 0 && s.Head.Seq >= o.Until {
			break
		}
		if _, _, err := s.Apply(raw); err != nil {
			return s, err
		}
	}
	if r := o.Remembered; r != nil && o.Until == 0 {
		switch {
		case s.Head.Seq < r.Seq:
			return s, fmt.Errorf("%w: head %d, but %d was seen", ErrRollback, s.Head.Seq, r.Seq)
		case s.Hashes[r.Seq-1] != r.Hash:
			return s, fmt.Errorf("%w: at record %d", ErrFork, r.Seq)
		}
	}
	return s, nil
}

// earlyLists finds the revocation lists the chain carries, before replay, so a
// revocation reaches back to the records it names. A list counts only if the
// root signed it.
func earlyLists(records [][]byte, o Options) []*cert.List {
	root := o.Root
	if root == nil {
		g, err := ParseRecord(records[0])
		if err != nil || g.Kind != Genesis {
			return nil
		}
		gb, err := DecodeGenesis(g.Body)
		if err != nil {
			return nil
		}
		if root, err = sign.ParsePublicKey(gb.Root); err != nil {
			return nil
		}
	}
	var out []*cert.List
	for _, raw := range records {
		r, err := ParseRecord(raw)
		if err != nil {
			continue
		}
		var l *cert.List
		switch r.Kind {
		case Revocation:
			l, _ = DecodeList(r.Body)
		case Signer:
			_, l, _ = DecodeSigner(r.Body)
		}
		if l != nil && l.Check(root, o.verifier()) == nil {
			out = append(out, l)
		}
	}
	return out
}
