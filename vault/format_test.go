package vault

import (
	"bytes"
	"testing"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/golden"
)

func TestGoldenFormats(t *testing.T) {
	dk := bytes.Repeat([]byte{0x42}, 32)
	k0, _ := objectKey(dk, 0)
	k1, _ := objectKey(dk, 1)
	vid := chain.VaultID{1, 2, 3}
	bid := chain.BackupID{4, 5, 6}
	ser := cert.Serial{7, 8, 9}
	tree := (&Tree{Entries: []Entry{
		{Path: "a", Dir: true, Mode: 0o755},
		{Path: "a/b.txt", Mode: 0o644, Size: 5, Hash: sha256sum([]byte("hello")), Object: 1},
		{Path: "c", Mode: 0o600, Size: 0, Hash: sha256sum(nil), Object: 2},
	}}).Encode()
	golden.Check(t, "object key 0", k0, "d02135c867fe2e265b3b8405e35a3d2fd5e7a086303f6abb5bcb11bc20c5d524")
	golden.Check(t, "object key 1", k1, "3c49ae6c685e614c98216d445b01aaa9311d2febdc56cdfae0c695391a79ebf2")
	golden.Check(t, "object bind", objectBind(vid, bid, 1), "4396036cbfe2b21f12a06c11163638c365ebb9b3ea7fc174c1fc152051c00ead")
	golden.Check(t, "wrap info", wrapInfo(vid, bid, ser), "8629c4547c79267cad81f43346c14da59867685448dd0668a36f0a4b05c7c1cc")
	golden.Check(t, "tree", tree, "d544dc76e8f785b34b2bd3dccb0ebbac5e15a580fac707296e221a115094c8a3")
}

func TestTreeRoundTrip(t *testing.T) {
	tr := &Tree{Entries: []Entry{
		{Path: "a", Dir: true, Mode: 0o755},
		{Path: "a/b", Mode: 0o644, Size: 5, Hash: sha256sum([]byte("hello")), Object: 1},
	}}
	got, err := DecodeTree(tr.Encode(), 2)
	if err != nil || !bytes.Equal(got.Encode(), tr.Encode()) {
		t.Fatalf("tree does not round trip: %v", err)
	}
	if _, err := DecodeTree(tr.Encode(), 3); err == nil {
		t.Error("a tree decodes against the wrong object count")
	}
	if _, err := DecodeTree(append(tr.Encode(), 0), 2); err == nil {
		t.Error("a tree with a trailing byte decodes")
	}
}

func FuzzDecodeTree(f *testing.F) {
	tr := &Tree{Entries: []Entry{
		{Path: "a", Dir: true, Mode: 0o755},
		{Path: "a/b", Mode: 0o644, Size: 5, Hash: sha256sum([]byte("hello")), Object: 1},
		{Path: "c", Mode: 0o600, Object: 2},
	}}
	f.Add(tr.Encode(), 3)
	f.Add([]byte{}, 1)
	f.Fuzz(func(t *testing.T, in []byte, objects int) {
		tr, err := DecodeTree(in, objects)
		if err != nil {
			return
		}
		if !bytes.Equal(tr.Encode(), in) {
			t.Fatal("a tree decodes but does not re-encode to its input")
		}
		for _, e := range tr.Entries {
			if ValidPath(e.Path) != nil || e.Mode > 0o777 {
				t.Fatalf("a decoded entry is not valid: %+v", e)
			}
		}
	})
}

func FuzzValidPath(f *testing.F) {
	for _, s := range []string{"a", "a/b", "../x", "/abs", "a//b", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if ValidPath(p) != nil {
			return
		}
		for _, c := range splitPath(p) {
			if c == "" || c == "." || c == ".." {
				t.Fatalf("%q passes but has the component %q", p, c)
			}
		}
		if p[0] == '/' {
			t.Fatalf("%q is absolute and passes", p)
		}
	})
}

func splitPath(p string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			out = append(out, p[start:i])
			start = i + 1
		}
	}
	return out
}
