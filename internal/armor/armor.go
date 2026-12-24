// Package armor stores KRYPT's binary objects as PEM text, one block per
// file, so keys and certificates can be read, copied and recognised.
package armor

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
)

const (
	SigningPrivate   = "KRYPT SIGNING PRIVATE KEY"
	RecipientPrivate = "KRYPT RECIPIENT PRIVATE KEY"
	SigningPublic    = "KRYPT SIGNING PUBLIC KEY"
	RecipientPublic  = "KRYPT RECIPIENT PUBLIC KEY"
	Certificate      = "KRYPT CERTIFICATE"
	Revocations      = "KRYPT REVOCATION LIST"
	SuitePolicy      = "KRYPT SUITE POLICY"
	Record           = "KRYPT RECORD"
)

// Encode armors b as one block of the given type.
func Encode(kind string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b})
}

// Decode reads exactly one block and returns its type and bytes. Anything
// around it but white space is refused.
func Decode(text []byte) (string, []byte, error) {
	block, rest := pem.Decode(text)
	if block == nil {
		return "", nil, errors.New("armor: no KRYPT block found")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return "", nil, errors.New("armor: more than one block, or text after the block")
	}
	if len(block.Headers) != 0 {
		return "", nil, errors.New("armor: headers are not allowed")
	}
	return block.Type, block.Bytes, nil
}

// DecodeAs reads one block and checks its type.
func DecodeAs(kind string, text []byte) ([]byte, error) {
	got, b, err := Decode(text)
	if err != nil {
		return nil, err
	}
	if got != kind {
		return nil, fmt.Errorf("armor: this is a %s, not a %s", got, kind)
	}
	return b, nil
}
