package vault

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/store"
)

// rewrapBatch is how many backups one rewrap record covers.
const rewrapBatch = 1024

// Signer is the vault's signing key and certificate.
type Signer struct {
	Cert *cert.Certificate
	Key  *sign.PrivateKey
}

// RotateRecipientOptions describe a recipient rotation.
type RotateRecipientOptions struct {
	// Old is a recipient key that opens every live backup.
	Old *kem.PrivateKey
	// New is the certificate of the recipient to add.
	New *cert.Certificate
	// Drop takes recipients out of the set that future backups are wrapped to.
	Drop   []cert.Serial
	Signer Signer
}

// RotateRecipient wraps every live backup's data key to a new recipient, then
// makes the new recipient part of the set for future backups. No data is
// touched: the cost is one key encapsulation per backup. The old recipient's
// key can be destroyed afterwards. Rerunning it after a failure carries on.
func (v *Vault) RotateRecipient(ctx context.Context, o RotateRecipientOptions) (rewrapped int, err error) {
	st, err := v.Open(ctx)
	if err != nil {
		return 0, err
	}
	if err := checkSigner(st, o.Signer.Cert, o.Signer.Key); err != nil {
		return 0, err
	}
	newPub, err := o.New.RecipientKey()
	if err != nil {
		return 0, err
	}
	var oldSerial cert.Serial
	found := false
	for s, c := range st.Certs {
		if pub, err := c.RecipientKey(); err == nil && pub.Equal(o.Old.Public()) {
			oldSerial, found = s, true
			break
		}
	}
	if !found {
		return 0, errors.New("vault: the old key is not one of this vault's recipients")
	}

	var items []chain.RewrapItem
	for _, id := range st.Order {
		b := st.Backups[id]
		if b.Deleted || b.Wraps[o.New.Serial] != nil {
			continue
		}
		wrapped := b.Wraps[oldSerial]
		if wrapped == nil {
			return 0, fmt.Errorf("vault: backup %s is not wrapped to the old key, so it cannot be rewrapped from it", id)
		}
		dk, err := kem.Unwrap(o.Old, wrapInfo(st.Vault, id, oldSerial), wrapped)
		if err != nil {
			return 0, fmt.Errorf("vault: backup %s: %w", id, err)
		}
		nw, err := kem.Wrap(newPub, wrapInfo(st.Vault, id, o.New.Serial), dk)
		if err != nil {
			return 0, err
		}
		items = append(items, chain.RewrapItem{Backup: id, Wrapped: nw})
	}
	for batch := range slices.Chunk(items, rewrapBatch) {
		body := (&chain.RewrapBody{Recipient: o.New, Items: batch}).Encode()
		if st, err = v.appendRecord(ctx, st, o.Signer.Cert, o.Signer.Key, func(*chain.State) (chain.Kind, []byte, error) {
			return chain.Rewrap, body, nil
		}); err != nil {
			return rewrapped, err
		}
		rewrapped += len(batch)
	}

	var set []*cert.Certificate
	for _, c := range st.Recipients {
		if !slices.Contains(o.Drop, c.Serial) && c.Serial != o.New.Serial {
			set = append(set, c)
		}
	}
	set = append([]*cert.Certificate{o.New}, set...)
	same := len(set) == len(st.Recipients)
	for i := range set {
		same = same && st.Recipients[i].Serial == set[i].Serial
	}
	if !same {
		_, err = v.appendRecord(ctx, st, o.Signer.Cert, o.Signer.Key, func(*chain.State) (chain.Kind, []byte, error) {
			return chain.Recipients, chain.EncodeRecipients(set), nil
		})
	}
	return rewrapped, err
}

// ChangeSignerOptions describe a change of signing certificate.
type ChangeSignerOptions struct {
	New Signer
	// Old is the current signer, which hands over. Nil for a takeover: the
	// new signer signs the record itself, which the vault accepts only when
	// the current signer is revoked, and List says so.
	Old *Signer
	// List is the root's revocation list. Required for a takeover.
	List *cert.List
}

// ChangeSigner installs a new signing certificate.
func (v *Vault) ChangeSigner(ctx context.Context, o ChangeSignerOptions) error {
	st, err := v.Open(ctx)
	if err != nil {
		return err
	}
	if o.Old == nil && o.List == nil {
		return errors.New("vault: a takeover needs the root's revocation list")
	}
	by := o.New
	if o.Old != nil {
		if err := checkSigner(st, o.Old.Cert, o.Old.Key); err != nil {
			return err
		}
		by = *o.Old
	}
	_, err = v.appendRecord(ctx, st, by.Cert, by.Key, func(*chain.State) (chain.Kind, []byte, error) {
		return chain.Signer, chain.EncodeSigner(o.New.Cert, o.List), nil
	})
	return err
}

// Revoke puts the root's revocation list into the vault's history.
func (v *Vault) Revoke(ctx context.Context, list *cert.List, by Signer) error {
	st, err := v.Open(ctx)
	if err != nil {
		return err
	}
	if err := checkSigner(st, by.Cert, by.Key); err != nil {
		return err
	}
	_, err = v.appendRecord(ctx, st, by.Cert, by.Key, func(*chain.State) (chain.Kind, []byte, error) {
		return chain.Revocation, chain.EncodeList(list), nil
	})
	return err
}

// SetPolicy puts the root's suite policy into the vault's history.
func (v *Vault) SetPolicy(ctx context.Context, doc *cert.PolicyDoc, by Signer) error {
	st, err := v.Open(ctx)
	if err != nil {
		return err
	}
	if err := checkSigner(st, by.Cert, by.Key); err != nil {
		return err
	}
	_, err = v.appendRecord(ctx, st, by.Cert, by.Key, func(*chain.State) (chain.Kind, []byte, error) {
		return chain.Policy, chain.EncodePolicy(doc), nil
	})
	return err
}

// Delete records that backups may go, and frees their objects if the store
// lets the client do that. A backup still under its retention lock is
// refused. It returns how many objects were freed.
func (v *Vault) Delete(ctx context.Context, ids []chain.BackupID, by Signer) (freed int, err error) {
	st, err := v.Open(ctx)
	if err != nil {
		return 0, err
	}
	if err := checkSigner(st, by.Cert, by.Key); err != nil {
		return 0, err
	}
	var objs []chain.Object
	for _, id := range ids {
		if b := st.Backups[id]; b != nil {
			objs = append(objs, b.Manifest.Objects...)
		}
	}
	if _, err = v.appendRecord(ctx, st, by.Cert, by.Key, func(*chain.State) (chain.Kind, []byte, error) {
		return chain.Delete, chain.EncodeDelete(ids), nil
	}); err != nil {
		return 0, err
	}
	if f, ok := v.Store.(store.Freer); ok {
		return freeObjects(ctx, f, st, objs)
	}
	return 0, nil
}

// freeObjects frees what no live backup still lists, so a locked backup's data
// is never freed by another's deletion. It returns how many it freed.
func freeObjects(ctx context.Context, f store.Freer, st *chain.State, objs []chain.Object) (freed int, err error) {
	for _, o := range st.Unreferenced(objs) {
		if err := f.Free(ctx, store.Hash(o.Hash)); err != nil {
			return freed, err
		}
		freed++
	}
	return freed, nil
}
