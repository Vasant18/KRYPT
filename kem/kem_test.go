package kem

import (
	"bytes"
	"testing"
	"testing/cryptotest"

	"github.com/Vasant18/krypt/internal/golden"
	"github.com/Vasant18/krypt/suite"
)

func gen(t testing.TB, s suite.KEM) *PrivateKey {
	t.Helper()
	k, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestWrapUnwrap(t *testing.T) {
	for _, s := range []suite.KEM{suite.XWing, suite.X25519} {
		k := gen(t, s)
		secret := bytes.Repeat([]byte{7}, 32)
		w, err := Wrap(k.Public(), []byte("backup 1"), secret)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unwrap(k, []byte("backup 1"), w)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("%s: unwrap: %v", s, err)
		}
		if _, err := Unwrap(k, []byte("backup 2"), w); err != ErrOpen {
			t.Errorf("%s: a key wrapped for one backup opens for another: %v", s, err)
		}
		if _, err := Unwrap(gen(t, s), []byte("backup 1"), w); err != ErrOpen {
			t.Errorf("%s: a key opens with another recipient's key", s)
		}
		for _, at := range []int{0, len(w) / 2, len(w) - 1} {
			bad := bytes.Clone(w)
			bad[at] ^= 1
			if _, err := Unwrap(k, []byte("backup 1"), bad); err == nil {
				t.Errorf("%s: a wrapped key with byte %d changed opens", s, at)
			}
		}
	}
}

func TestEncodings(t *testing.T) {
	for _, s := range []suite.KEM{suite.XWing, suite.X25519} {
		k := gen(t, s)
		p, err := ParsePublicKey(k.Public().Bytes())
		if err != nil || !p.Equal(k.Public()) || p.ID() != k.Public().ID() {
			t.Fatalf("%s: public key does not round trip: %v", s, err)
		}
		raw, _ := k.Bytes()
		k2, err := ParsePrivateKey(raw)
		if err != nil || !k2.Public().Equal(k.Public()) {
			t.Fatalf("%s: private key does not round trip: %v", s, err)
		}
		if _, err := ParsePublicKey(append(k.Public().Bytes(), 0)); err == nil {
			t.Errorf("%s: a public key with a trailing byte is accepted", s)
		}
	}
	if _, err := ParsePublicKey([]byte{0x12, 0x34, 1}); err == nil {
		t.Error("an unknown scheme is accepted")
	}
	if _, err := ParsePublicKey(nil); err == nil {
		t.Error("an empty key is accepted")
	}
}

func TestGolden(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 2)
	k := gen(t, suite.XWing)
	w, err := Wrap(k.Public(), []byte("golden"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	golden.Check(t, "xwing public key", k.Public().Bytes(), "2048eedca68696b5060d83ea58575545903540237f13e5dba2f75cb1ae19aa00")
	golden.Check(t, "xwing wrapped key", w, "959927da84afd5bfe86d4e21181571e65e4819b8a9619f7db55cad0a9c06e3e1")
}

func BenchmarkWrap(b *testing.B) {
	for _, s := range []suite.KEM{suite.XWing, suite.X25519} {
		k := gen(b, s)
		b.Run(s.String(), func(b *testing.B) {
			for b.Loop() {
				Wrap(k.Public(), []byte("bench"), make([]byte, 32))
			}
		})
	}
}

func BenchmarkUnwrap(b *testing.B) {
	for _, s := range []suite.KEM{suite.XWing, suite.X25519} {
		k := gen(b, s)
		w, _ := Wrap(k.Public(), []byte("bench"), make([]byte, 32))
		b.Run(s.String(), func(b *testing.B) {
			for b.Loop() {
				Unwrap(k, []byte("bench"), w)
			}
		})
	}
}

func BenchmarkGenerate(b *testing.B) {
	for _, s := range []suite.KEM{suite.XWing, suite.X25519} {
		b.Run(s.String(), func(b *testing.B) {
			for b.Loop() {
				Generate(s)
			}
		})
	}
}

func FuzzParseAndUnwrap(f *testing.F) {
	k, _ := Generate(suite.XWing)
	w, _ := Wrap(k.Public(), []byte("info"), bytes.Repeat([]byte{1}, 32))
	f.Add(k.Public().Bytes(), w)
	f.Add([]byte{0x64, 0x7a}, []byte{})
	f.Fuzz(func(t *testing.T, pub, wrapped []byte) {
		if p, err := ParsePublicKey(pub); err == nil && !bytes.Equal(p.Bytes(), pub) {
			t.Fatal("a public key parses but does not re-encode to its input")
		}
		if out, err := Unwrap(k, []byte("info"), wrapped); err == nil && len(out) != 32 {
			t.Fatalf("a wrapped key opens to %d bytes", len(out))
		}
	})
}
