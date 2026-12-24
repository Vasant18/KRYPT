// Package kem wraps a backup's data key to a recipient with HPKE (RFC 9180).
// The default KEM is MLKEM768-X25519 (X-Wing): opening a wrapped key needs
// both the ML-KEM and the X25519 secrets.
package kem

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

// ErrOpen is returned when a wrapped key does not open with a private key.
var ErrOpen = errors.New("kem: the wrapped key does not open with this key")

func scheme(s suite.KEM) (hpke.KEM, error) {
	switch s {
	case suite.XWing:
		return hpke.MLKEM768X25519(), nil
	case suite.X25519:
		return hpke.DHKEM(ecdh.X25519()), nil
	}
	return nil, fmt.Errorf("kem: unknown scheme %s", s)
}

func kdf() hpke.KDF   { return hpke.HKDFSHA256() }
func aead() hpke.AEAD { return hpke.AES256GCM() }

// PublicKey receives wrapped keys.
type PublicKey struct {
	Scheme suite.KEM
	pk     hpke.PublicKey
}

// PrivateKey opens them.
type PrivateKey struct {
	Scheme suite.KEM
	sk     hpke.PrivateKey
}

// Generate makes a key pair from crypto/rand.
func Generate(s suite.KEM) (*PrivateKey, error) {
	k, err := scheme(s)
	if err != nil {
		return nil, err
	}
	sk, err := k.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &PrivateKey{Scheme: s, sk: sk}, nil
}

func (k *PrivateKey) Public() *PublicKey { return &PublicKey{Scheme: k.Scheme, pk: k.sk.PublicKey()} }

// Bytes is the public key's encoding.
func (p *PublicKey) Bytes() []byte {
	var w wire.Writer
	w.U16(uint16(p.Scheme))
	w.Raw(p.pk.Bytes())
	return w.Bytes()
}

// ID names the key, the same way sign names signing keys.
func (p *PublicKey) ID() sign.KeyID {
	h := sha256.New()
	h.Write([]byte("KRYPT key id v1\x00"))
	h.Write(p.Bytes())
	var id sign.KeyID
	copy(id[:], h.Sum(nil))
	return id
}

func (p *PublicKey) Equal(q *PublicKey) bool {
	return q != nil && string(p.Bytes()) == string(q.Bytes())
}

// ParsePublicKey reads a public key's encoding.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) < 2 {
		return nil, errors.New("kem: public key: input ends early")
	}
	r := wire.NewReader(b)
	s := suite.KEM(r.U16())
	k, err := scheme(s)
	if err != nil {
		return nil, err
	}
	pk, err := k.NewPublicKey(b[2:])
	if err != nil {
		return nil, fmt.Errorf("kem: public key: %w", err)
	}
	p := &PublicKey{Scheme: s, pk: pk}
	if string(p.Bytes()) != string(b) {
		return nil, errors.New("kem: public key is not in its canonical form")
	}
	return p, nil
}

// Bytes is the private key's encoding. Keep it secret.
func (k *PrivateKey) Bytes() ([]byte, error) {
	raw, err := k.sk.Bytes()
	if err != nil {
		return nil, err
	}
	var w wire.Writer
	w.U16(uint16(k.Scheme))
	w.Raw(raw)
	return w.Bytes(), nil
}

// ParsePrivateKey reads a private key's encoding.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) < 2 {
		return nil, errors.New("kem: private key: input ends early")
	}
	s := suite.KEM(wire.NewReader(b).U16())
	k, err := scheme(s)
	if err != nil {
		return nil, err
	}
	sk, err := k.NewPrivateKey(b[2:])
	if err != nil {
		return nil, fmt.Errorf("kem: private key: %w", err)
	}
	return &PrivateKey{Scheme: s, sk: sk}, nil
}

// Wrap seals secret to p. info binds where the secret belongs, so a wrapped
// key cannot be moved to another backup or recipient.
func Wrap(p *PublicKey, info, secret []byte) ([]byte, error) {
	return hpke.Seal(p.pk, kdf(), aead(), info, secret)
}

// Unwrap opens a key Wrap sealed, with the same info.
func Unwrap(k *PrivateKey, info, wrapped []byte) ([]byte, error) {
	out, err := hpke.Open(k.sk, kdf(), aead(), info, wrapped)
	if err != nil {
		return nil, ErrOpen
	}
	return out, nil
}
