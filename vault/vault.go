// Package vault is the client: it backs a directory up into a store as
// encrypted objects and a signed record, restores one, and runs the vault's
// key rotations. It trusts nothing the store returns: every record is
// verified, and every object is checked against the signed manifest.
package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/suite"
)

var (
	// ErrEmpty means the store holds no vault.
	ErrEmpty = errors.New("vault: there is no vault here")
	// ErrNotSigner means the key and certificate offered are not the vault's
	// current signer.
	ErrNotSigner = errors.New("vault: this is not the vault's current signing certificate")
	// ErrUntrusted means a record would not be trusted if it were appended.
	ErrUntrusted = errors.New("vault: the record would not be trusted")
	// ErrWrongVault means the store holds a different vault than the one
	// expected.
	ErrWrongVault = errors.New("vault: the store holds a different vault than the one expected")
	// ErrUnknownVault means nothing says which vault this store should hold.
	ErrUnknownVault = errors.New("vault: this store has not been used before: give the vault's ID, or allow first use")
)

// maxAttempts is how many times a record is rebuilt after another writer got
// in first.
const maxAttempts = 24

// Vault is a client's view of one vault.
type Vault struct {
	Store store.Store
	// Root is the root key the vault must be rooted in. It is required: a
	// client never takes the store's word for who the root is.
	Root *sign.PublicKey
	// Policy is what this client accepts; the zero value is suite.Default.
	Policy suite.Policy
	// Revocations are lists known from outside the vault.
	Revocations []*cert.List
	// ID is the vault this client expects the store to hold. A store that
	// holds another vault is refused. The zero value means it is not known yet.
	ID chain.VaultID
	// Location says where the store is: an address or a path. With a Memory it
	// is bound to the vault the first time, and a store at that location that
	// later holds another vault is refused.
	Location string
	// FirstUse lets a run bind a location to whichever vault it finds there,
	// when neither ID nor an earlier binding says which it should be. It is
	// the operator's explicit decision to trust the store's word once.
	FirstUse bool
	// Memory remembers heads, lists and bindings between runs; nil for none.
	Memory *Memory
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

func (v *Vault) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Open reads the whole chain from the store, verifies it against the root,
// the policy and what was remembered, and returns the state. On a hard error
// the state is what verified before it, with the error. Records that are
// linked in but not trusted are in State.Untrusted: callers decide what that
// means to them.
func (v *Vault) Open(ctx context.Context) (*chain.State, error) {
	return v.openUntil(ctx, 0)
}

// OpenUntil verifies only the first n records: to use a good prefix of a
// chain whose later records do not verify. The remembered head is not checked.
func (v *Vault) OpenUntil(ctx context.Context, n uint64) (*chain.State, error) {
	return v.openUntil(ctx, n)
}

func (v *Vault) openUntil(ctx context.Context, until uint64) (*chain.State, error) {
	if v.Root == nil {
		return nil, errors.New("vault: no root key was given")
	}
	recs, err := v.Store.Records(ctx, 1)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, ErrEmpty
	}
	first, err := chain.ParseRecord(recs[0])
	if err != nil {
		return nil, err
	}
	if err := v.checkWhich(first.Vault); err != nil {
		return nil, err
	}
	o := chain.Options{Root: v.Root, Policy: v.Policy, Revocations: v.Revocations, Now: v.Now, Until: until}
	if o.Remembered, err = v.Memory.Head(first.Vault); err != nil {
		return nil, err
	}
	o.Revocations = v.Revocations
	o.Known = v.Memory.Revocations(v.Root)
	st, err := chain.Verify(recs, o)
	if err != nil {
		return st, err
	}
	if err := v.Memory.Bind(v.Location, st.Vault); err != nil {
		return st, err
	}
	if until == 0 {
		if err := v.Memory.Update(st.Vault, st.Head, v.Root, st.Lists); err != nil {
			return st, fmt.Errorf("vault: remembering the head: %w", err)
		}
	}
	return st, nil
}

// checkWhich refuses a store whose vault is not the one this client expects:
// by the ID it was given, or by the vault its location was bound to. The
// remembered head is looked up under this identity, so it must not be one the
// store can choose freely.
func (v *Vault) checkWhich(got chain.VaultID) error {
	known := false
	if v.ID != (chain.VaultID{}) {
		known = true
		if got != v.ID {
			return fmt.Errorf("%w: expected %s, found %s", ErrWrongVault, v.ID, got)
		}
	}
	bound, ok, err := v.Memory.Binding(v.Location)
	if err != nil {
		return err
	}
	if ok {
		known = true
		if got != bound {
			return fmt.Errorf("%w: %q was bound to %s, now holds %s", ErrWrongVault, v.Location, bound, got)
		}
	}
	if !known && !v.FirstUse {
		return ErrUnknownVault
	}
	return nil
}

// InitOptions describe a new vault.
type InitOptions struct {
	Name       string
	Policy     *cert.PolicyDoc
	Signer     *sign.PrivateKey
	SignerCert *cert.Certificate
	Recipients []*cert.Certificate
	// Vault is the vault's ID; random when zero.
	Vault chain.VaultID
}

// Init writes a vault's first record into an empty store.
func (v *Vault) Init(ctx context.Context, o InitOptions) (chain.VaultID, error) {
	if v.Root == nil {
		return chain.VaultID{}, errors.New("vault: no root key was given")
	}
	if seq, _, err := v.Store.Head(ctx); err != nil {
		return chain.VaultID{}, err
	} else if seq != 0 {
		return chain.VaultID{}, errors.New("vault: the store already holds a vault")
	}
	id := o.Vault
	if id == (chain.VaultID{}) {
		if _, err := rand.Read(id[:]); err != nil {
			return id, err
		}
	}
	g := &chain.GenesisBody{Name: o.Name, Root: v.Root.Bytes(), Policy: o.Policy, Signer: o.SignerCert, Recipients: o.Recipients}
	rec, err := chain.New(id, 1, chain.Hash{}, v.now().Unix(), chain.Genesis, g.Encode(), o.SignerCert, o.Signer)
	if err != nil {
		return id, err
	}
	// Check it as any reader will, before it is the vault's first record.
	st := chain.NewState(chain.Options{Root: v.Root, Policy: v.Policy, Revocations: v.Revocations, Now: v.Now})
	if _, _, err := st.Apply(rec.Bytes()); err != nil {
		return id, err
	}
	if err := v.Store.Append(ctx, rec.Bytes()); err != nil {
		return id, err
	}
	if err := v.Memory.Bind(v.Location, id); err != nil {
		return id, err
	}
	return id, v.Memory.Update(id, chain.Head{Seq: 1, Hash: rec.Hash()}, v.Root, nil)
}

// appendRecord builds the next record from the state's head, checks it as any
// reader will, and appends it. If another writer got in first, it reopens the
// vault and builds again.
func (v *Vault) appendRecord(ctx context.Context, st *chain.State, signerCert *cert.Certificate, key *sign.PrivateKey,
	build func(st *chain.State) (chain.Kind, []byte, error)) (*chain.State, error) {
	for attempt := 0; attempt < maxAttempts; attempt++ {
		kind, body, err := build(st)
		if err != nil {
			return st, err
		}
		t := max(v.now().Unix(), st.HeadTime)
		rec, err := chain.New(st.Vault, st.Head.Seq+1, st.Head.Hash, t, kind, body, signerCert, key)
		if err != nil {
			return st, err
		}
		p, err := st.Prepare(rec.Bytes())
		if err != nil {
			return st, err
		}
		if p.Untrusted != "" {
			return st, fmt.Errorf("%w: %s", ErrUntrusted, p.Untrusted)
		}
		// A list that could not be remembered is refused before it is appended,
		// not after: a record this client then could not account for would be
		// in the vault already.
		if err := v.Memory.Fits(v.Root, carriedLists(kind, body)); err != nil {
			return st, err
		}
		err = v.Store.Append(ctx, rec.Bytes())
		if err == nil {
			p.Commit(st)
			if err := v.Memory.Update(st.Vault, st.Head, v.Root, st.Lists); err != nil {
				return st, err
			}
			return st, nil
		}
		if !errors.Is(err, store.ErrConflict) {
			return st, err
		}
		// A pause no one else shares, so rivals do not collide again in step.
		time.Sleep(time.Duration(mrand.IntN(15)) * time.Millisecond)
		if st, err = v.Open(ctx); err != nil {
			return st, err
		}
	}
	return st, errors.New("vault: another writer kept getting in first")
}

// carriedLists are the revocation lists a record body carries.
func carriedLists(kind chain.Kind, body []byte) []*cert.List {
	switch kind {
	case chain.Revocation:
		if l, err := chain.DecodeList(body); err == nil {
			return []*cert.List{l}
		}
	case chain.Signer:
		if _, l, err := chain.DecodeSigner(body); err == nil && l != nil {
			return []*cert.List{l}
		}
	}
	return nil
}

// checkSigner confirms a key and certificate are the vault's current signer.
func checkSigner(st *chain.State, c *cert.Certificate, k *sign.PrivateKey) error {
	if c == nil || k == nil || st.Signer.Serial != c.Serial {
		return ErrNotSigner
	}
	pub, err := c.SigningKey()
	if err != nil || !pub.Equal(k.Public()) {
		return ErrNotSigner
	}
	return nil
}
