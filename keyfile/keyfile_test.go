package keyfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"

	"github.com/Vasant18/krypt/internal/armor"
	"github.com/Vasant18/krypt/internal/golden"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

func TestMain(m *testing.M) {
	iterations = 1000
	os.Exit(m.Run())
}

var pass = []byte("correct horse")

func TestSigningKeyFile(t *testing.T) {
	k, _ := sign.Generate(suite.MLDSA65Ed25519)
	text, err := SealSigning(k, pass)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenSigning(text, pass)
	if err != nil || !got.Public().Equal(k.Public()) {
		t.Fatalf("open: %v", err)
	}
	if _, err := OpenSigning(text, []byte("wrong")); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a wrong passphrase gives %v", err)
	}
	if _, err := OpenRecipient(text, pass); err == nil {
		t.Error("a signing key opens as a recipient key")
	}
	kind, pub, err := PublicOf(text)
	if err != nil || kind != armor.SigningPublic || !bytes.Equal(pub, k.Public().Bytes()) {
		t.Errorf("public part: %s %v", kind, err)
	}
	if _, err := SealSigning(k, nil); err == nil {
		t.Error("an empty passphrase is accepted")
	}
}

func TestRecipientKeyFile(t *testing.T) {
	k, _ := kem.Generate(suite.XWing)
	text, err := SealRecipient(k, pass)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenRecipient(text, pass)
	if err != nil || !got.Public().Equal(k.Public()) {
		t.Fatalf("open: %v", err)
	}
}

// Any change to the file, header or sealed part, stops it opening.
func TestChangedFileDoesNotOpen(t *testing.T) {
	k, _ := sign.Generate(suite.MLDSA65Ed25519)
	text, _ := SealSigning(k, pass)
	raw, _ := armor.DecodeAs(armor.SigningPrivate, text)
	for at := 0; at < len(raw); at += 97 {
		bad := bytes.Clone(raw)
		bad[at] ^= 1
		if _, err := OpenSigning(armor.Encode(armor.SigningPrivate, bad), pass); err == nil {
			t.Fatalf("a file with byte %d changed opens", at)
		}
	}
	// The public key stored beside the private key cannot be swapped.
	other, _ := sign.Generate(suite.MLDSA65Ed25519)
	h, _ := parse(raw)
	swapped := bytes.Replace(raw, h.public, other.Public().Bytes(), 1)
	if _, err := OpenSigning(armor.Encode(armor.SigningPrivate, swapped), pass); err == nil {
		t.Fatal("a file with another public key opens")
	}
}

func TestWriteRefusesToReplace(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	if err := Write(p, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	if err := Write(p, []byte("b")); err == nil {
		t.Fatal("an existing key file was replaced")
	}
}

func TestArmor(t *testing.T) {
	text := armor.Encode(armor.Certificate, []byte{1, 2, 3})
	if _, err := armor.DecodeAs(armor.Certificate, append(text, text...)); err == nil {
		t.Error("two blocks are accepted")
	}
	if _, err := armor.DecodeAs(armor.Record, text); err == nil {
		t.Error("a block of another type is accepted")
	}
	if _, err := armor.DecodeAs(armor.Certificate, []byte("hello")); err == nil {
		t.Error("text with no block is accepted")
	}
}

func TestGolden(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 3)
	k, _ := sign.Generate(suite.MLDSA65Ed25519)
	text, err := SealSigning(k, pass)
	if err != nil {
		t.Fatal(err)
	}
	golden.Check(t, "sealed signing key", text, "8b2bfdc6c5925a4c8cdd8cfced3850d72307551447f126374ada9f17b86c0d82")
}

// A file whose sealed key and stored public key disagree is refused, even
// when it was made that way rather than changed.
func TestMismatchedPublicKey(t *testing.T) {
	k, _ := sign.Generate(suite.MLDSA65Ed25519)
	other, _ := sign.Generate(suite.MLDSA65Ed25519)
	b, err := seal(kindSigning, other.Public().Bytes(), k.Bytes(), pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSigning(armor.Encode(armor.SigningPrivate, b), pass); err == nil {
		t.Fatal("a signing key file with another public key opens")
	}
	rk, _ := kem.Generate(suite.XWing)
	ro, _ := kem.Generate(suite.XWing)
	raw, _ := rk.Bytes()
	b, _ = seal(kindRecipient, ro.Public().Bytes(), raw, pass)
	if _, err := OpenRecipient(armor.Encode(armor.RecipientPrivate, b), pass); err == nil {
		t.Fatal("a recipient key file with another public key opens")
	}
}

func FuzzOpen(f *testing.F) {
	k, _ := sign.Generate(suite.MLDSA65Ed25519)
	good, _ := SealSigning(k, pass)
	rk, _ := kem.Generate(suite.XWing)
	goodR, _ := SealRecipient(rk, pass)
	f.Add(good)
	f.Add(goodR)
	f.Add([]byte("-----BEGIN KRYPT SIGNING PRIVATE KEY-----\n-----END KRYPT SIGNING PRIVATE KEY-----\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		// Nothing a file holds may make opening panic or take long.
		OpenSigning(in, pass)
		OpenRecipient(in, pass)
		PublicOf(in)
	})
}
