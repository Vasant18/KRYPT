// Package sign is KRYPT's signatures: ML-DSA and Ed25519 together, over the
// same message, where both must verify. The message each half signs names
// the composite scheme and a purpose, so a half cannot be stripped off and
// passed as a signature of another scheme, and a signature made for one
// purpose is not valid for another.
package sign

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/suite"
)

// KeyID names a public key: a hash of its encoding.
type KeyID [16]byte

func (id KeyID) String() string { return fmt.Sprintf("%x", id[:]) }

// ErrBadSignature is returned for a signature that does not verify.
var ErrBadSignature = errors.New("sign: the signature does not verify")

func params(s suite.Sig) (mldsa.Parameters, bool, error) {
	switch s {
	case suite.Ed25519:
		return mldsa.Parameters{}, false, nil
	case suite.MLDSA65Ed25519:
		return mldsa.MLDSA65(), true, nil
	case suite.MLDSA87Ed25519:
		return mldsa.MLDSA87(), true, nil
	}
	return mldsa.Parameters{}, false, fmt.Errorf("sign: unknown scheme %s", s)
}

// PublicKey verifies signatures.
type PublicKey struct {
	Scheme suite.Sig
	ml     *mldsa.PublicKey
	ed     ed25519.PublicKey
}

// PrivateKey makes signatures.
type PrivateKey struct {
	Scheme suite.Sig
	ml     *mldsa.PrivateKey
	ed     ed25519.PrivateKey
}

// Generate makes a key pair from crypto/rand.
func Generate(s suite.Sig) (*PrivateKey, error) {
	p, hasML, err := params(s)
	if err != nil {
		return nil, err
	}
	k := &PrivateKey{Scheme: s}
	if hasML {
		if k.ml, err = mldsa.GenerateKey(p); err != nil {
			return nil, err
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, err
	}
	k.ed = ed25519.NewKeyFromSeed(seed)
	return k, nil
}

func (k *PrivateKey) Public() *PublicKey {
	p := &PublicKey{Scheme: k.Scheme, ed: k.ed.Public().(ed25519.PublicKey)}
	if k.ml != nil {
		p.ml = k.ml.PublicKey()
	}
	return p
}

// message is what both halves sign.
func message(s suite.Sig, purpose string, msg []byte) []byte {
	var w wire.Writer
	w.Raw([]byte("KRYPT composite v1\x00"))
	w.U16(uint16(s))
	w.U8(uint8(len(purpose)))
	w.Raw([]byte(purpose))
	w.Raw(msg)
	return w.Bytes()
}

func checkPurpose(purpose string) error {
	if purpose == "" || len(purpose) > 255 {
		return errors.New("sign: a purpose is 1 to 255 bytes")
	}
	return nil
}

// Sign signs msg for purpose.
func (k *PrivateKey) Sign(purpose string, msg []byte) ([]byte, error) {
	if err := checkPurpose(purpose); err != nil {
		return nil, err
	}
	m := message(k.Scheme, purpose, msg)
	var w wire.Writer
	w.U16(uint16(k.Scheme))
	if k.ml != nil {
		s, err := k.ml.Sign(rand.Reader, m, &mldsa.Options{Context: purpose})
		if err != nil {
			return nil, err
		}
		w.Raw(s)
	}
	w.Raw(ed25519.Sign(k.ed, m))
	return w.Bytes(), nil
}

// SignatureSize is the length of a signature of scheme s.
func SignatureSize(s suite.Sig) int {
	p, hasML, err := params(s)
	if err != nil {
		return 0
	}
	n := 2 + ed25519.SignatureSize
	if hasML {
		n += p.SignatureSize()
	}
	return n
}

// Verify checks sig is this key's signature of msg for purpose. Both halves
// are always checked.
func (p *PublicKey) Verify(purpose string, msg, sig []byte) error {
	if err := checkPurpose(purpose); err != nil {
		return err
	}
	if len(sig) != SignatureSize(p.Scheme) {
		return ErrBadSignature
	}
	r := wire.NewReader(sig)
	if suite.Sig(r.U16()) != p.Scheme {
		return ErrBadSignature
	}
	m := message(p.Scheme, purpose, msg)
	mlOK := true
	if p.ml != nil {
		mp, _, _ := params(p.Scheme)
		mlOK = mldsa.Verify(p.ml, m, r.Raw(mp.SignatureSize()), &mldsa.Options{Context: purpose}) == nil
	}
	edOK := ed25519.Verify(p.ed, m, r.Raw(ed25519.SignatureSize))
	if r.End() != nil || !mlOK || !edOK {
		return ErrBadSignature
	}
	return nil
}

// Bytes is the public key's encoding.
func (p *PublicKey) Bytes() []byte {
	var w wire.Writer
	w.U16(uint16(p.Scheme))
	if p.ml != nil {
		w.Raw(p.ml.Bytes())
	}
	w.Raw(p.ed)
	return w.Bytes()
}

// ID names the key.
func (p *PublicKey) ID() KeyID {
	h := sha256.New()
	h.Write([]byte("KRYPT key id v1\x00"))
	h.Write(p.Bytes())
	var id KeyID
	copy(id[:], h.Sum(nil))
	return id
}

func (p *PublicKey) Equal(q *PublicKey) bool {
	return q != nil && string(p.Bytes()) == string(q.Bytes())
}

// ParsePublicKey reads a public key's encoding.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	r := wire.NewReader(b)
	s := suite.Sig(r.U16())
	mp, hasML, err := params(s)
	if err != nil {
		return nil, err
	}
	pk := &PublicKey{Scheme: s}
	if hasML {
		raw := r.Raw(mp.PublicKeySize())
		if r.Err() == nil {
			if pk.ml, err = mldsa.NewPublicKey(mp, raw); err != nil {
				return nil, fmt.Errorf("sign: %w", err)
			}
		}
	}
	pk.ed = ed25519.PublicKey(r.Raw(ed25519.PublicKeySize))
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("sign: public key: %w", err)
	}
	return pk, nil
}

// Bytes is the private key's encoding: the seeds. Keep it secret.
func (k *PrivateKey) Bytes() []byte {
	var w wire.Writer
	w.U16(uint16(k.Scheme))
	if k.ml != nil {
		w.Raw(k.ml.Bytes())
	}
	w.Raw(k.ed.Seed())
	return w.Bytes()
}

// ParsePrivateKey reads a private key's encoding.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	r := wire.NewReader(b)
	s := suite.Sig(r.U16())
	mp, hasML, err := params(s)
	if err != nil {
		return nil, err
	}
	k := &PrivateKey{Scheme: s}
	if hasML {
		seed := r.Raw(mldsa.PrivateKeySize)
		if r.Err() == nil {
			if k.ml, err = mldsa.NewPrivateKey(mp, seed); err != nil {
				return nil, fmt.Errorf("sign: %w", err)
			}
		}
	}
	seed := r.Raw(ed25519.SeedSize)
	if err := r.End(); err != nil {
		return nil, fmt.Errorf("sign: private key: %w", err)
	}
	k.ed = ed25519.NewKeyFromSeed(seed)
	return k, nil
}
