// Package suite names KRYPT's algorithms and decides which are accepted.
// Identifiers are written into signed records, so a verifier sees exactly
// which schemes protected a backup and can refuse a weaker one.
package suite

import (
	"fmt"
	"slices"
	"strings"
)

// Sig identifies a signature scheme.
type Sig uint16

const (
	// Ed25519 alone: classical, never accepted by default. It exists to show
	// a downgrade is refused and to compare costs.
	Ed25519 Sig = 0x0100
	// MLDSA65Ed25519 signs with both; both must verify.
	MLDSA65Ed25519 Sig = 0x0201
	// MLDSA87Ed25519 is the root's composite.
	MLDSA87Ed25519 Sig = 0x0202
)

func (s Sig) String() string {
	switch s {
	case Ed25519:
		return "Ed25519"
	case MLDSA65Ed25519:
		return "ML-DSA-65+Ed25519"
	case MLDSA87Ed25519:
		return "ML-DSA-87+Ed25519"
	}
	return fmt.Sprintf("sig(0x%04x)", uint16(s))
}

// KEM identifies a key encapsulation mechanism by its HPKE KEM ID.
type KEM uint16

const (
	// X25519 alone (DHKEM): classical, never accepted by default.
	X25519 KEM = 0x0020
	// XWing is HPKE's MLKEM768-X25519 hybrid.
	XWing KEM = 0x647a
)

func (k KEM) String() string {
	switch k {
	case X25519:
		return "DHKEM(X25519)"
	case XWing:
		return "MLKEM768-X25519"
	}
	return fmt.Sprintf("kem(0x%04x)", uint16(k))
}

// AEAD identifies the data cipher and its segment framing.
type AEAD uint16

const (
	// AES256GCMStream is AES-256-GCM in 64 KiB STREAM segments.
	AES256GCMStream AEAD = 0x0001
)

func (a AEAD) String() string {
	if a == AES256GCMStream {
		return "AES-256-GCM-STREAM-64K"
	}
	return fmt.Sprintf("aead(0x%04x)", uint16(a))
}

// Policy lists what a verifier accepts.
type Policy struct {
	Sigs  []Sig
	KEMs  []KEM
	AEADs []AEAD
}

// Default accepts only the hybrid schemes.
func Default() Policy {
	return Policy{
		Sigs:  []Sig{MLDSA65Ed25519, MLDSA87Ed25519},
		KEMs:  []KEM{XWing},
		AEADs: []AEAD{AES256GCMStream},
	}
}

func (p Policy) Sig(s Sig) error {
	if !slices.Contains(p.Sigs, s) {
		return fmt.Errorf("suite: signature scheme %s is not accepted", s)
	}
	return nil
}

func (p Policy) KEM(k KEM) error {
	if !slices.Contains(p.KEMs, k) {
		return fmt.Errorf("suite: key encapsulation %s is not accepted", k)
	}
	return nil
}

func (p Policy) AEAD(a AEAD) error {
	if !slices.Contains(p.AEADs, a) {
		return fmt.Errorf("suite: cipher %s is not accepted", a)
	}
	return nil
}

// Intersect is what both policies accept: a vault's own policy can narrow a
// verifier's, never widen it.
func (p Policy) Intersect(q Policy) Policy {
	var out Policy
	for _, s := range p.Sigs {
		if slices.Contains(q.Sigs, s) {
			out.Sigs = append(out.Sigs, s)
		}
	}
	for _, k := range p.KEMs {
		if slices.Contains(q.KEMs, k) {
			out.KEMs = append(out.KEMs, k)
		}
	}
	for _, a := range p.AEADs {
		if slices.Contains(q.AEADs, a) {
			out.AEADs = append(out.AEADs, a)
		}
	}
	return out
}

func (p Policy) String() string {
	var parts []string
	for _, s := range p.Sigs {
		parts = append(parts, s.String())
	}
	for _, k := range p.KEMs {
		parts = append(parts, k.String())
	}
	for _, a := range p.AEADs {
		parts = append(parts, a.String())
	}
	return strings.Join(parts, ", ")
}
