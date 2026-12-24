package sign

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"testing/cryptotest"

	"github.com/Vasant18/krypt/internal/golden"
	"github.com/Vasant18/krypt/internal/wire"
	"github.com/Vasant18/krypt/suite"
)

var schemes = []suite.Sig{suite.Ed25519, suite.MLDSA65Ed25519, suite.MLDSA87Ed25519}

func gen(t *testing.T, s suite.Sig) *PrivateKey {
	t.Helper()
	k, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignAndVerify(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.String(), func(t *testing.T) {
			k := gen(t, s)
			msg := []byte("backup of /home/alice")
			sig, err := k.Sign("krypt test", msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != SignatureSize(s) {
				t.Fatalf("signature is %d bytes, want %d", len(sig), SignatureSize(s))
			}
			p := k.Public()
			if err := p.Verify("krypt test", msg, sig); err != nil {
				t.Fatalf("a good signature does not verify: %v", err)
			}
			if p.Verify("krypt other", msg, sig) == nil {
				t.Error("a signature verifies for another purpose")
			}
			if p.Verify("krypt test", []byte("backup of /home/bob"), sig) == nil {
				t.Error("a signature verifies for another message")
			}
			if gen(t, s).Public().Verify("krypt test", msg, sig) == nil {
				t.Error("a signature verifies under another key")
			}
			if p.Verify("krypt test", msg, append(sig, 0)) == nil || p.Verify("krypt test", msg, sig[:len(sig)-1]) == nil {
				t.Error("a signature of the wrong length verifies")
			}
		})
	}
}

// Each half must be checked: a signature whose ML-DSA half or whose Ed25519
// half is broken is refused.
func TestBothHalvesAreChecked(t *testing.T) {
	for _, s := range []suite.Sig{suite.MLDSA65Ed25519, suite.MLDSA87Ed25519} {
		k := gen(t, s)
		msg := []byte("record 7")
		sig, _ := k.Sign("krypt test", msg)
		mlEnd := len(sig) - ed25519.SignatureSize
		for _, at := range []int{2, mlEnd / 2, mlEnd - 1, mlEnd, len(sig) - 1} {
			bad := bytes.Clone(sig)
			bad[at] ^= 0x01
			if k.Public().Verify("krypt test", msg, bad) == nil {
				t.Errorf("%s: a signature with byte %d changed verifies", s, at)
			}
		}
	}
}

// The Ed25519 half of a composite signature is not an Ed25519 signature: the
// message it signed names the composite scheme.
func TestStrippedHalfIsRefused(t *testing.T) {
	k := gen(t, suite.MLDSA65Ed25519)
	msg := []byte("record 7")
	sig, _ := k.Sign("krypt test", msg)
	var w wire.Writer
	w.U16(uint16(suite.Ed25519))
	w.Raw(sig[len(sig)-ed25519.SignatureSize:])
	classical := &PublicKey{Scheme: suite.Ed25519, ed: k.Public().ed}
	if classical.Verify("krypt test", msg, w.Bytes()) == nil {
		t.Fatal("the Ed25519 half passes as an Ed25519 signature")
	}
	// A signature that names another scheme than the key's is refused.
	relabelled := bytes.Clone(sig)
	relabelled[1] = byte(suite.MLDSA87Ed25519 & 0xff)
	if k.Public().Verify("krypt test", msg, relabelled) == nil {
		t.Fatal("a signature relabelled with another scheme verifies")
	}
}

func TestEncodings(t *testing.T) {
	for _, s := range schemes {
		k := gen(t, s)
		p, err := ParsePublicKey(k.Public().Bytes())
		if err != nil || !p.Equal(k.Public()) {
			t.Fatalf("%s: public key does not round trip: %v", s, err)
		}
		k2, err := ParsePrivateKey(k.Bytes())
		if err != nil || !k2.Public().Equal(k.Public()) {
			t.Fatalf("%s: private key does not round trip: %v", s, err)
		}
		if _, err := ParsePublicKey(append(k.Public().Bytes(), 0)); err == nil {
			t.Errorf("%s: a public key with a trailing byte is accepted", s)
		}
		if _, err := ParsePublicKey(k.Public().Bytes()[:10]); err == nil {
			t.Errorf("%s: a short public key is accepted", s)
		}
		if _, err := ParsePrivateKey(append(k.Bytes(), 0)); err == nil {
			t.Errorf("%s: a private key with a trailing byte is accepted", s)
		}
	}
	if _, err := ParsePublicKey([]byte{0xff, 0xff, 1, 2}); err == nil {
		t.Error("an unknown scheme is accepted")
	}
	k := gen(t, suite.MLDSA65Ed25519)
	if _, err := k.Sign("", nil); err == nil {
		t.Error("an empty purpose is accepted")
	}
	if k.Public().ID() == gen(t, suite.MLDSA65Ed25519).Public().ID() {
		t.Error("two keys have the same ID")
	}
}

func TestGolden(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	k := gen(t, suite.MLDSA65Ed25519)
	sig, err := k.Sign("krypt golden", []byte("golden"))
	if err != nil {
		t.Fatal(err)
	}
	golden.Check(t, "mldsa65 public key", k.Public().Bytes(), "423cb9fa5eea4cb3fa707fe8cc2483e7c559be14c1a83b25306b995620379d20")
	golden.Check(t, "mldsa65 private key", k.Bytes(), "01fe8fcc00f8ccfd436af9ce69f95724453e2acf2ed69fa810c2c520435aeebe")
	golden.Check(t, "mldsa65 signature", sig, "55fbcd7d5bae05ec6b468cee6c276d78970f43d56f9fdeea1a32be6af96f3697")
	root := gen(t, suite.MLDSA87Ed25519)
	golden.Check(t, "mldsa87 public key", root.Public().Bytes(), "db5ebb38b4a549c114841f11c76889457d273aae422e564e63a74905c660ec8a")
}

func TestBadSignatureError(t *testing.T) {
	k := gen(t, suite.MLDSA65Ed25519)
	err := k.Public().Verify("krypt test", nil, make([]byte, SignatureSize(suite.MLDSA65Ed25519)))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func BenchmarkSign(b *testing.B) {
	for _, s := range schemes {
		k, _ := Generate(s)
		msg := make([]byte, 512)
		b.Run(s.String(), func(b *testing.B) {
			for b.Loop() {
				k.Sign("krypt bench", msg)
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, s := range schemes {
		k, _ := Generate(s)
		msg := make([]byte, 512)
		sig, _ := k.Sign("krypt bench", msg)
		p := k.Public()
		b.Run(s.String(), func(b *testing.B) {
			for b.Loop() {
				p.Verify("krypt bench", msg, sig)
			}
		})
	}
}

func BenchmarkGenerate(b *testing.B) {
	for _, s := range schemes {
		b.Run(s.String(), func(b *testing.B) {
			for b.Loop() {
				Generate(s)
			}
		})
	}
}

func FuzzParseKeys(f *testing.F) {
	k, _ := Generate(suite.MLDSA65Ed25519)
	f.Add(k.Public().Bytes())
	f.Add(k.Bytes())
	f.Add([]byte{0x02, 0x01})
	f.Fuzz(func(t *testing.T, in []byte) {
		if p, err := ParsePublicKey(in); err == nil && !bytes.Equal(p.Bytes(), in) {
			t.Fatal("a public key parses but does not re-encode to its input")
		}
		if k, err := ParsePrivateKey(in); err == nil && !bytes.Equal(k.Bytes(), in) {
			t.Fatal("a private key parses but does not re-encode to its input")
		}
	})
}

func FuzzVerify(f *testing.F) {
	k, _ := Generate(suite.MLDSA65Ed25519)
	sig, _ := k.Sign("krypt fuzz", []byte("m"))
	f.Add(sig, []byte("m"))
	f.Add([]byte{}, []byte{})
	pub := k.Public()
	f.Fuzz(func(t *testing.T, sig, msg []byte) {
		if err := pub.Verify("krypt fuzz", msg, sig); err == nil && !bytes.Equal(msg, []byte("m")) {
			t.Fatal("a signature verifies for a message that was not signed")
		}
	})
}
