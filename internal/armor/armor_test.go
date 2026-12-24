package armor

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	b := []byte("some bytes")
	kind, got, err := Decode(Encode(Certificate, b))
	if err != nil || kind != Certificate || !bytes.Equal(got, b) {
		t.Fatalf("%q %q %v", kind, got, err)
	}
	if _, err := DecodeAs(Record, Encode(Certificate, b)); err == nil {
		t.Error("a certificate decodes as a record")
	}
}

func TestRefusals(t *testing.T) {
	one := Encode(Certificate, []byte("a"))
	cases := map[string][]byte{
		"empty":      nil,
		"no block":   []byte("hello"),
		"two blocks": append(bytes.Clone(one), one...),
		"text after": append(bytes.Clone(one), "junk"...),
		"a header":   []byte("-----BEGIN KRYPT CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\nYQ==\n-----END KRYPT CERTIFICATE-----\n"),
	}
	for name, in := range cases {
		if _, _, err := Decode(in); err == nil {
			t.Errorf("%s: decodes", name)
		}
	}
	if _, _, err := Decode(append([]byte("\n  \n"), append(bytes.Clone(one), "\n \n"...)...)); err != nil {
		t.Errorf("white space around a block is refused: %v", err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(Encode(Certificate, []byte("a")))
	f.Add([]byte("-----BEGIN X-----\n-----END X-----\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		kind, b, err := Decode(in)
		if err != nil {
			return
		}
		k2, b2, err := Decode(Encode(kind, b))
		if err != nil || k2 != kind || !bytes.Equal(b2, b) {
			t.Fatalf("a block that decodes does not survive re-encoding: %v", err)
		}
	})
}
