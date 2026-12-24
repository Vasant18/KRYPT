package chain

import (
	"errors"
	"fmt"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/suite"
)

const (
	bodyVersion   = 1
	maxName       = 256
	maxCertBytes  = 1 << 14
	maxWrapped    = 1 << 12
	maxRecipients = 16
	maxObjects    = 1 << 20
	maxItems      = 1 << 16
)

// BackupID names one backup. It is random and part of what a data key is
// wrapped for, so a wrapped key cannot be moved to another backup.
type BackupID [16]byte

func (b BackupID) String() string { return fmt.Sprintf("%x", b[:]) }

// Wrap is a backup's data key sealed to one recipient.
type Wrap struct {
	Recipient cert.Serial
	Wrapped   []byte
}

// Object is one encrypted object: named by the SHA-256 of its ciphertext.
type Object struct {
	Hash [32]byte
	Size uint64
}

// Manifest is a backup record's body. Its first object is the sealed file
// tree, and the others are file contents.
type Manifest struct {
	ID        BackupID
	Name      string
	LockUntil int64 // Unix seconds; 0 for none
	AEAD      suite.AEAD
	Wraps     []Wrap
	Objects   []Object
}

// Encode is the manifest's canonical encoding.
func (m *Manifest) Encode() []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	w.Raw(m.ID[:])
	w.String(m.Name)
	w.I64(m.LockUntil)
	w.U16(uint16(m.AEAD))
	w.U32(uint32(len(m.Wraps)))
	for _, x := range m.Wraps {
		w.Raw(x.Recipient[:])
		w.Var(x.Wrapped)
	}
	w.U32(uint32(len(m.Objects)))
	for _, o := range m.Objects {
		w.Raw(o.Hash[:])
		w.U64(o.Size)
	}
	return w.Bytes()
}

// DecodeManifest reads a manifest.
func DecodeManifest(b []byte) (*Manifest, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, fmt.Errorf("chain: manifest: unknown version %d", v)
	}
	m := &Manifest{}
	copy(m.ID[:], r.Raw(16))
	m.Name = r.String(maxName)
	m.LockUntil = r.I64()
	m.AEAD = suite.AEAD(r.U16())
	for range r.Count(maxRecipients) {
		var x Wrap
		copy(x.Recipient[:], r.Raw(16))
		x.Wrapped = r.Var(maxWrapped)
		if r.Err() != nil {
			break
		}
		m.Wraps = append(m.Wraps, x)
	}
	n := r.Count(maxObjects)
	m.Objects = make([]Object, 0, min(n, 1024))
	for range n {
		var o Object
		copy(o.Hash[:], r.Raw(32))
		o.Size = r.U64()
		if r.Err() != nil {
			break
		}
		m.Objects = append(m.Objects, o)
	}
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: manifest: %w", err)
	}
	return m, nil
}

// GenesisBody starts a vault.
type GenesisBody struct {
	Name       string
	Root       []byte // the root's public key
	Policy     *cert.PolicyDoc
	Signer     *cert.Certificate
	Recipients []*cert.Certificate
}

func (g *GenesisBody) Encode() []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	w.String(g.Name)
	w.Var(g.Root)
	w.Var(g.Policy.Bytes())
	w.Var(g.Signer.Bytes())
	writeCerts(&w, g.Recipients)
	return w.Bytes()
}

func writeCerts(w *wire.Writer, cs []*cert.Certificate) {
	w.U32(uint32(len(cs)))
	for _, c := range cs {
		w.Var(c.Bytes())
	}
}

func readCerts(r *wire.Reader, max int) ([]*cert.Certificate, error) {
	var out []*cert.Certificate
	for range r.Count(max) {
		c, err := cert.Parse(r.Var(maxCertBytes))
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, r.Err()
}

func DecodeGenesis(b []byte) (*GenesisBody, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, fmt.Errorf("chain: genesis: unknown version %d", v)
	}
	g := &GenesisBody{Name: r.String(maxName), Root: r.Var(1 << 13)}
	doc := r.Var(1 << 14)
	sc := r.Var(maxCertBytes)
	if err := r.Err(); err != nil {
		return nil, fmt.Errorf("chain: genesis: %w", err)
	}
	var err error
	if g.Policy, err = cert.ParsePolicyDoc(doc); err != nil {
		return nil, err
	}
	if g.Signer, err = cert.Parse(sc); err != nil {
		return nil, err
	}
	if g.Recipients, err = readCerts(r, maxRecipients); err != nil {
		return nil, fmt.Errorf("chain: genesis: %w", err)
	}
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: genesis: %w", err)
	}
	return g, nil
}

// RewrapItem is one backup's data key, sealed to the new recipient.
type RewrapItem struct {
	Backup  BackupID
	Wrapped []byte
}

// RewrapBody seals earlier backups' keys to another recipient.
type RewrapBody struct {
	Recipient *cert.Certificate
	Items     []RewrapItem
}

func (b *RewrapBody) Encode() []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	w.Var(b.Recipient.Bytes())
	w.U32(uint32(len(b.Items)))
	for _, it := range b.Items {
		w.Raw(it.Backup[:])
		w.Var(it.Wrapped)
	}
	return w.Bytes()
}

func DecodeRewrap(b []byte) (*RewrapBody, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, fmt.Errorf("chain: rewrap: unknown version %d", v)
	}
	cb := r.Var(maxCertBytes)
	if err := r.Err(); err != nil {
		return nil, fmt.Errorf("chain: rewrap: %w", err)
	}
	c, err := cert.Parse(cb)
	if err != nil {
		return nil, err
	}
	out := &RewrapBody{Recipient: c}
	for range r.Count(maxItems) {
		var it RewrapItem
		copy(it.Backup[:], r.Raw(16))
		it.Wrapped = r.Var(maxWrapped)
		if r.Err() != nil {
			break
		}
		out.Items = append(out.Items, it)
	}
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: rewrap: %w", err)
	}
	return out, nil
}

// EncodeSigner is the body of a signer record: the new certificate, and
// optionally the root's revocation list that justifies a takeover, so a
// server learns of the revocation from the record that needs it.
func EncodeSigner(c *cert.Certificate, revs *cert.List) []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	w.Var(c.Bytes())
	if revs != nil {
		w.Bool(true)
		w.Var(revs.Bytes())
	} else {
		w.Bool(false)
	}
	return w.Bytes()
}

func DecodeSigner(b []byte) (*cert.Certificate, *cert.List, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, nil, fmt.Errorf("chain: signer: unknown version %d", v)
	}
	cb := r.Var(maxCertBytes)
	has := r.Bool()
	var lb []byte
	if has {
		lb = r.Var(1 << 22)
	}
	if err := r.End(); err != nil {
		return nil, nil, fmt.Errorf("chain: signer: %w", err)
	}
	c, err := cert.Parse(cb)
	if err != nil {
		return nil, nil, err
	}
	if !has {
		return c, nil, nil
	}
	l, err := cert.ParseList(lb)
	return c, l, err
}

// EncodeRecipients is the body of a recipients record: the full set for
// future backups.
func EncodeRecipients(cs []*cert.Certificate) []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	writeCerts(&w, cs)
	return w.Bytes()
}

func DecodeRecipients(b []byte) ([]*cert.Certificate, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, fmt.Errorf("chain: recipients: unknown version %d", v)
	}
	cs, err := readCerts(r, maxRecipients)
	if err != nil {
		return nil, fmt.Errorf("chain: recipients: %w", err)
	}
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: recipients: %w", err)
	}
	return cs, nil
}

// EncodeList is the body of a revocation record.
func EncodeList(l *cert.List) []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	w.Var(l.Bytes())
	return w.Bytes()
}

func DecodeList(b []byte) (*cert.List, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, fmt.Errorf("chain: revocation: unknown version %d", v)
	}
	lb := r.Var(1 << 22)
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: revocation: %w", err)
	}
	return cert.ParseList(lb)
}

// EncodePolicy is the body of a policy record.
func EncodePolicy(d *cert.PolicyDoc) []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	w.Var(d.Bytes())
	return w.Bytes()
}

func DecodePolicy(b []byte) (*cert.PolicyDoc, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, fmt.Errorf("chain: policy: unknown version %d", v)
	}
	db := r.Var(1 << 14)
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: policy: %w", err)
	}
	return cert.ParsePolicyDoc(db)
}

// EncodeDelete is the body of a delete record.
func EncodeDelete(ids []BackupID) []byte {
	var w wire.Writer
	w.U8(bodyVersion)
	w.U32(uint32(len(ids)))
	for _, id := range ids {
		w.Raw(id[:])
	}
	return w.Bytes()
}

func DecodeDelete(b []byte) ([]BackupID, error) {
	r := wire.NewReader(b)
	if v := r.U8(); r.Err() == nil && v != bodyVersion {
		return nil, fmt.Errorf("chain: delete: unknown version %d", v)
	}
	var out []BackupID
	for range r.Count(maxItems) {
		var id BackupID
		copy(id[:], r.Raw(16))
		if r.Err() != nil {
			break
		}
		out = append(out, id)
	}
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: delete: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("chain: delete: no backups named")
	}
	return out, nil
}
