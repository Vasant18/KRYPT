package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/krypt/internal/armor"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

func writeRoot(t *testing.T, dir, name string) string {
	t.Helper()
	k, err := sign.Generate(suite.MLDSA87Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, armor.Encode(armor.SigningPublic, k.Public().Bytes()), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func vaultsFile(t *testing.T, dir, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, "vaults.json")
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
	return p
}

func TestLoadVaults(t *testing.T) {
	dir := t.TempDir()
	writeRoot(t, dir, "root.pub")
	id1, id2 := strings.Repeat("a1", 16), strings.Repeat("b2", 16)
	entry := func(id, root string) string {
		return `{"id":"` + id + `","root":"` + root + `","reader":"reader-token-0123456789","writer":"writer-token-0123456789"}`
	}
	good := vaultsFile(t, dir, "["+entry(id1, "root.pub")+"]", 0o600)
	got, err := loadVaults(good)
	if err != nil || len(got) != 1 {
		t.Fatalf("a good file: %v %v", got, err)
	}
	for _, v := range got {
		if v.Root == nil || v.Tokens.Writer == "" {
			t.Fatal("the root or tokens were not read")
		}
	}
	cases := map[string]struct {
		body string
		mode os.FileMode
		want string
	}{
		"a file others can read":   {"[" + entry(id1, "root.pub") + "]", 0o644, "owner only"},
		"a file the group reads":   {"[" + entry(id1, "root.pub") + "]", 0o640, "owner only"},
		"no vaults":                {"[]", 0o600, "no vaults"},
		"not JSON":                 {"nope", 0o600, "vaults.json"},
		"an unknown field":         {`[{"id":"` + id1 + `","root":"root.pub","reader":"r","writer":"w","admin":true}]`, 0o600, "unknown field"},
		"a bad ID":                 {"[" + entry("zz", "root.pub") + "]", 0o600, "vault ID"},
		"a repeated ID":            {"[" + entry(id1, "root.pub") + "," + entry(id1, "root.pub") + "]", 0o600, "twice"},
		"a missing root":           {"[" + entry(id1, "missing.pub") + "]", 0o600, "missing.pub"},
		"a root that is not a key": {"[" + entry(id1, "vaults.json") + "]", 0o600, "root key"},
	}
	for name, c := range cases {
		p := vaultsFile(t, dir, c.body, c.mode)
		if _, err := loadVaults(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	_ = id2
}

func TestInitCertAndPin(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	cert, key := filepath.Join(dir, "s.crt"), filepath.Join(dir, "s.key")
	if err := run([]string{"init-cert", "-cert", cert, "-key", key, "-host", "localhost"}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	first := out.String()
	if !strings.HasPrefix(first, "pin ") || len(strings.TrimSpace(first)) != len("pin ")+64 {
		t.Fatalf("init-cert printed %q", first)
	}
	out.Reset()
	if err := run([]string{"pin", "-cert", cert}, &out, &errb); err != nil || out.String() != first {
		t.Fatalf("pin printed %q, %v", out.String(), err)
	}
	if info, _ := os.Stat(key); info.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", info.Mode())
	}
	if err := run([]string{"init-cert", "-cert", cert, "-key", key, "-host", "localhost"}, &out, &errb); err == nil {
		t.Error("a certificate is overwritten")
	}
	if err := run([]string{"init-cert", "-cert", filepath.Join(dir, "x"), "-key", filepath.Join(dir, "y")}, &out, &errb); err == nil {
		t.Error("a certificate with no host is made")
	}
	if err := run([]string{"serve-nothing"}, &out, &errb); err == nil {
		t.Error("a server starts with no configuration")
	}
}

func TestVersionNamesTheProgram(t *testing.T) {
	for _, arg := range []string{"--version", "version"} {
		var out, errb bytes.Buffer
		if err := run([]string{arg}, &out, &errb); err != nil || !strings.HasPrefix(out.String(), "kryptd ") {
			t.Errorf("%s: %v, output %q", arg, err, out.String())
		}
	}
}

func TestTheExampleVaultsFileLoads(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "examples", "vaults.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeRoot(t, dir, "root.pub")
	p := vaultsFile(t, dir, string(text), 0o600)
	got, err := loadVaults(p)
	if err != nil || len(got) != 1 {
		t.Fatalf("the example does not load: %v %v", got, err)
	}
}
