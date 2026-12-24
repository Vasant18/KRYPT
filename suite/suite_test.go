package suite

import "testing"

func TestDefaultRefusesClassical(t *testing.T) {
	p := Default()
	if p.Sig(Ed25519) == nil || p.KEM(X25519) == nil {
		t.Fatal("the default policy accepts a classical-only scheme")
	}
	if p.Sig(MLDSA65Ed25519) != nil || p.KEM(XWing) != nil || p.AEAD(AES256GCMStream) != nil {
		t.Fatal("the default policy refuses a hybrid scheme")
	}
}

func TestIntersectNeverWidens(t *testing.T) {
	wide := Policy{Sigs: []Sig{Ed25519, MLDSA65Ed25519}, KEMs: []KEM{X25519, XWing}, AEADs: []AEAD{AES256GCMStream}}
	got := Default().Intersect(wide)
	if got.Sig(Ed25519) == nil || got.KEM(X25519) == nil {
		t.Fatal("a wider policy widened the default")
	}
	if got.Sig(MLDSA65Ed25519) != nil || got.Sig(MLDSA87Ed25519) == nil {
		t.Fatal("intersection is wrong")
	}
}
