// Package chain is a vault's history: an append-only chain of signed records,
// and the state replaying it gives. The same code runs in the client, which
// trusts nothing the server says, and in the server, which refuses a record
// that would not verify.
package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/sign"
)

const (
	purposeRecord = "krypt record"
	version       = 1

	// MaxRecord is the longest record: a backup of a million files lists a
	// million objects.
	MaxRecord = 64 << 20
	maxSig    = 1 << 13
)

// Kind says what a record does.
type Kind uint8

const (
	Genesis    Kind = 1 // the first record: root, policy, first signer and recipients
	Backup     Kind = 2 // one backup's manifest
	Rewrap     Kind = 3 // a backup's key wrapped to another recipient
	Signer     Kind = 4 // a new signing certificate takes over
	Recipients Kind = 5 // the recipients of future backups
	Revocation Kind = 6 // the root's revocation list
	Delete     Kind = 7 // backups whose retention lock has passed
	Policy     Kind = 8 // the root's suite policy
)

func (k Kind) String() string {
	switch k {
	case Genesis:
		return "genesis"
	case Backup:
		return "backup"
	case Rewrap:
		return "rewrap"
	case Signer:
		return "signer"
	case Recipients:
		return "recipients"
	case Revocation:
		return "revocation"
	case Delete:
		return "delete"
	case Policy:
		return "policy"
	}
	return fmt.Sprintf("kind(%d)", uint8(k))
}

func (k Kind) valid() bool { return k >= Genesis && k <= Policy }

// VaultID names a vault. Every record carries it, so a record cannot be moved
// into another vault.
type VaultID [16]byte

func (v VaultID) String() string { return hex.EncodeToString(v[:]) }

// ParseVaultID reads a vault ID from hex.
func ParseVaultID(s string) (VaultID, error) {
	var v VaultID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(v) {
		return v, errors.New("chain: a vault ID is 32 hex digits")
	}
	copy(v[:], b)
	return v, nil
}

// Hash links a record to the one before it.
type Hash [32]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// Record is one entry in the chain.
type Record struct {
	Vault  VaultID
	Seq    uint64
	Prev   Hash
	Time   int64 // Unix seconds, set by the signer
	Kind   Kind
	Body   []byte
	Signer cert.Serial // the certificate whose key signed it
	Sig    []byte

	tbs  []byte
	hash Hash
}

func (r *Record) tbsBytes() []byte {
	var w wire.Writer
	w.U8(version)
	w.Raw(r.Vault[:])
	w.U64(r.Seq)
	w.Raw(r.Prev[:])
	w.I64(r.Time)
	w.U8(uint8(r.Kind))
	w.Var(r.Body)
	w.Raw(r.Signer[:])
	return w.Bytes()
}

// Bytes is the record's canonical encoding.
func (r *Record) Bytes() []byte {
	var w wire.Writer
	w.Var(r.tbs)
	w.Var(r.Sig)
	return w.Bytes()
}

// Hash names the record: the chain's next record carries it.
func (r *Record) Hash() Hash { return r.hash }

func hashOf(enc []byte) Hash {
	h := sha256.New()
	h.Write([]byte("KRYPT record hash v1\x00"))
	h.Write(enc)
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

// New signs a record. signer is the certificate for key.
func New(vault VaultID, seq uint64, prev Hash, time int64, kind Kind, body []byte, signer *cert.Certificate, key *sign.PrivateKey) (*Record, error) {
	if !kind.valid() {
		return nil, fmt.Errorf("chain: unknown record kind %d", uint8(kind))
	}
	if seq == 0 {
		return nil, errors.New("chain: records are numbered from 1")
	}
	if len(body) > MaxRecord-1<<16 {
		return nil, errors.New("chain: the record body is too long")
	}
	r := &Record{Vault: vault, Seq: seq, Prev: prev, Time: time, Kind: kind, Body: body, Signer: signer.Serial}
	r.tbs = r.tbsBytes()
	sig, err := key.Sign(purposeRecord, r.tbs)
	if err != nil {
		return nil, err
	}
	r.Sig = sig
	r.hash = hashOf(r.Bytes())
	return r, nil
}

// ParseRecord reads a record. It checks the encoding only: the signature is
// checked against the state it applies to.
func ParseRecord(b []byte) (*Record, error) {
	if len(b) > MaxRecord {
		return nil, errors.New("chain: the record is too long")
	}
	r := wire.NewReader(b)
	tbs := r.Var(MaxRecord)
	sig := r.Var(maxSig)
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("chain: record: %w", err)
	}
	t := wire.NewReader(tbs)
	rec := &Record{tbs: tbs, Sig: sig}
	if v := t.U8(); t.Err() == nil && v != version {
		return nil, fmt.Errorf("chain: record: unknown version %d", v)
	}
	copy(rec.Vault[:], t.Raw(16))
	rec.Seq = t.U64()
	copy(rec.Prev[:], t.Raw(32))
	rec.Time = t.I64()
	rec.Kind = Kind(t.U8())
	rec.Body = t.Var(MaxRecord)
	copy(rec.Signer[:], t.Raw(16))
	if err := t.End(); err != nil {
		return nil, fmt.Errorf("chain: record: %w", err)
	}
	if !rec.Kind.valid() {
		return nil, fmt.Errorf("chain: record: unknown kind %d", uint8(rec.Kind))
	}
	if rec.Seq == 0 {
		return nil, errors.New("chain: record: sequence number 0")
	}
	rec.hash = hashOf(b)
	return rec, nil
}
