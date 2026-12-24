// Package keyfile keeps private keys on disk sealed with a passphrase:
// PBKDF2-HMAC-SHA256 derives an AES-256-GCM key, and the public key is
// stored beside the sealed private key so it can be read without the
// passphrase. The whole header is the cipher's additional data, so it cannot
// be swapped for another key's.
package keyfile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Vasant18/krypt/internal/armor"
	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
)

// Iterations is the PBKDF2 work factor for new key files.
const Iterations = 600_000

// iterations is lowered by this package's own tests only.
var iterations = Iterations

const (
	kindSigning   = 1
	kindRecipient = 2
	maxIterations = 10_000_000
	magic         = "KRYPTKF1"
)

// ErrPassphrase is returned when a key file does not open: the passphrase is
// wrong, or the file was changed.
var ErrPassphrase = errors.New("keyfile: wrong passphrase, or the file was changed")

func seal(kind uint8, public, private, pass []byte) ([]byte, error) {
	if len(pass) == 0 {
		return nil, errors.New("keyfile: an empty passphrase is not allowed")
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	var h wire.Writer
	h.Raw([]byte(magic))
	h.U8(kind)
	h.Var(public)
	h.Raw(salt)
	h.U32(uint32(iterations))
	h.Raw(nonce)
	gcm, err := derive(pass, salt, iterations)
	if err != nil {
		return nil, err
	}
	out := h.Bytes()
	out = append(out[:len(out):len(out)], gcm.Seal(nil, nonce, private, out)...)
	return out, nil
}

func derive(pass, salt []byte, n int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, string(pass), salt, n, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// header is a parsed key file before it is opened.
type header struct {
	kind   uint8
	public []byte
	salt   []byte
	n      int
	nonce  []byte
	aad    []byte
	sealed []byte
}

func parse(b []byte) (*header, error) {
	r := wire.NewReader(b)
	if string(r.Raw(len(magic))) != magic {
		return nil, errors.New("keyfile: not a KRYPT key file")
	}
	h := &header{kind: r.U8(), public: r.Var(1 << 16), salt: r.Raw(16), n: int(r.U32()), nonce: r.Raw(12)}
	if err := r.Err(); err != nil {
		return nil, fmt.Errorf("keyfile: %w", err)
	}
	if h.n < 1 || h.n > maxIterations {
		return nil, fmt.Errorf("keyfile: %d iterations is out of range", h.n)
	}
	used := len(magic) + 1 + 4 + len(h.public) + 16 + 4 + 12
	h.aad, h.sealed = b[:used], b[used:]
	return h, nil
}

func (h *header) open(pass []byte) ([]byte, error) {
	gcm, err := derive(pass, h.salt, h.n)
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, h.nonce, h.sealed, h.aad)
	if err != nil {
		return nil, ErrPassphrase
	}
	return out, nil
}

// SealSigning seals a signing key.
func SealSigning(k *sign.PrivateKey, pass []byte) ([]byte, error) {
	b, err := seal(kindSigning, k.Public().Bytes(), k.Bytes(), pass)
	if err != nil {
		return nil, err
	}
	return armor.Encode(armor.SigningPrivate, b), nil
}

// SealRecipient seals a recipient key.
func SealRecipient(k *kem.PrivateKey, pass []byte) ([]byte, error) {
	priv, err := k.Bytes()
	if err != nil {
		return nil, err
	}
	b, err := seal(kindRecipient, k.Public().Bytes(), priv, pass)
	if err != nil {
		return nil, err
	}
	return armor.Encode(armor.RecipientPrivate, b), nil
}

// OpenSigning opens a sealed signing key, and checks it matches the public
// key stored beside it.
func OpenSigning(text, pass []byte) (*sign.PrivateKey, error) {
	b, err := armor.DecodeAs(armor.SigningPrivate, text)
	if err != nil {
		return nil, err
	}
	h, err := parse(b)
	if err != nil {
		return nil, err
	}
	if h.kind != kindSigning {
		return nil, errors.New("keyfile: not a signing key")
	}
	raw, err := h.open(pass)
	if err != nil {
		return nil, err
	}
	k, err := sign.ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	if string(k.Public().Bytes()) != string(h.public) {
		return nil, errors.New("keyfile: the private key does not match its public key")
	}
	return k, nil
}

// OpenRecipient opens a sealed recipient key.
func OpenRecipient(text, pass []byte) (*kem.PrivateKey, error) {
	b, err := armor.DecodeAs(armor.RecipientPrivate, text)
	if err != nil {
		return nil, err
	}
	h, err := parse(b)
	if err != nil {
		return nil, err
	}
	if h.kind != kindRecipient {
		return nil, errors.New("keyfile: not a recipient key")
	}
	raw, err := h.open(pass)
	if err != nil {
		return nil, err
	}
	k, err := kem.ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	if string(k.Public().Bytes()) != string(h.public) {
		return nil, errors.New("keyfile: the private key does not match its public key")
	}
	return k, nil
}

// PublicOf reads the public key stored in a sealed key file, without the
// passphrase: armor type and encoding of the matching public key file.
func PublicOf(text []byte) (string, []byte, error) {
	kind, b, err := armor.Decode(text)
	if err != nil {
		return "", nil, err
	}
	h, err := parse(b)
	if err != nil {
		return "", nil, err
	}
	switch {
	case kind == armor.SigningPrivate && h.kind == kindSigning:
		return armor.SigningPublic, h.public, nil
	case kind == armor.RecipientPrivate && h.kind == kindRecipient:
		return armor.RecipientPublic, h.public, nil
	}
	return "", nil, errors.New("keyfile: not a KRYPT private key file")
}

// Write creates path with mode 0600, and refuses to replace a file.
func Write(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
