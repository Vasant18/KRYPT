package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type cli struct {
	t   *testing.T
	dir string
	env map[string]string
	ask func(string) ([]byte, error)
}

func newCLI(t *testing.T) *cli {
	t.Helper()
	return &cli{t: t, dir: t.TempDir(), env: map[string]string{"KRYPT_PASSPHRASE": "a long test passphrase"}}
}

func (c *cli) p(name string) string { return filepath.Join(c.dir, name) }

// run runs one command in-process and returns its output and exit code.
func (c *cli) run(args ...string) (string, string, int) {
	c.t.Helper()
	var out, errb bytes.Buffer
	e := &env{in: strings.NewReader(""), out: &out, err: &errb, getenv: func(k string) string { return c.env[k] }, ask: c.ask}
	code := run(e, args)
	return out.String(), errb.String(), code
}

func (c *cli) mustRun(args ...string) string {
	c.t.Helper()
	out, errs, code := c.run(args...)
	if code != 0 {
		c.t.Fatalf("krypt %s: exit %d\n%s%s", strings.Join(args, " "), code, out, errs)
	}
	return out
}

func (c *cli) fails(code int, contains string, args ...string) {
	c.t.Helper()
	out, errs, got := c.run(args...)
	if got != code || !strings.Contains(out+errs, contains) {
		c.t.Fatalf("krypt %s: exit %d (want %d), output %q %q (want it to contain %q)", strings.Join(args, " "), got, code, out, errs, contains)
	}
}

func (c *cli) setup() {
	c.t.Helper()
	c.mustRun("keygen", "root", "-out", c.p("root.key"))
	c.mustRun("keygen", "signer", "-out", c.p("signer.key"))
	c.mustRun("keygen", "recipient", "-out", c.p("ops.key"))
	c.mustRun("keygen", "recipient", "-out", c.p("escrow.key"))
	c.mustRun("cert", "-root", c.p("root.key"), "-key", c.p("signer.key.pub"), "-usage", "sign", "-subject", "alice signer", "-out", c.p("signer.crt"))
	c.mustRun("cert", "-root", c.p("root.key"), "-key", c.p("ops.key.pub"), "-usage", "recipient", "-subject", "ops", "-out", c.p("ops.crt"))
	c.mustRun("cert", "-root", c.p("root.key"), "-key", c.p("escrow.key.pub"), "-usage", "recipient", "-subject", "escrow", "-out", c.p("escrow.crt"))
	c.mustRun("policy", "-root", c.p("root.key"), "-out", c.p("policy.krypt"))
}

func (c *cli) vaultFlags(id string) []string {
	f := []string{"-store", "dir:" + c.p("store"), "-root", c.p("root.key.pub"), "-state", c.p("state.json")}
	if id != "" {
		f = append(f, "-vault", id)
	}
	return f
}

var vaultID = regexp.MustCompile(`vault ([0-9a-f]{32}) created`)

func (c *cli) initVault() string {
	c.t.Helper()
	args := append([]string{"init"}, c.vaultFlags("")...)
	args = append(args, "-policy", c.p("policy.krypt"), "-signer", c.p("signer.key"), "-signer-cert", c.p("signer.crt"),
		"-recipient", c.p("ops.crt"), "-recipient", c.p("escrow.crt"), "-name", "cli vault")
	m := vaultID.FindStringSubmatch(c.mustRun(args...))
	if m == nil {
		c.t.Fatal("init did not print the vault ID")
	}
	return m[1]
}

func (c *cli) source() string {
	src := c.p("src")
	os.MkdirAll(filepath.Join(src, "sub"), 0o700)
	os.WriteFile(filepath.Join(src, "a.txt"), []byte("alpha"), 0o600)
	os.WriteFile(filepath.Join(src, "sub", "b.bin"), bytes.Repeat([]byte("b"), 100000), 0o644)
	return src
}

func TestKeysAndABackupRoundTrip(t *testing.T) {
	c := newCLI(t)
	c.setup()
	for _, f := range []string{"root.key", "root.key.pub", "signer.crt", "policy.krypt"} {
		if _, err := os.Stat(c.p(f)); err != nil {
			t.Fatal(err)
		}
	}
	if info, _ := os.Stat(c.p("root.key")); info.Mode().Perm() != 0o600 {
		t.Errorf("a private key file has mode %v", info.Mode())
	}
	id := c.initVault()
	src := c.source()
	out := c.mustRun(append([]string{"backup", "-name", "first", "-signer", c.p("signer.key"), "-signer-cert", c.p("signer.crt"), src}, c.vaultFlags(id)...)...)
	if !strings.Contains(out, "2 files") || !strings.Contains(out, "record 2") {
		t.Fatalf("backup output: %s", out)
	}
	list := c.mustRun(append([]string{"list"}, c.vaultFlags(id)...)...)
	if !strings.Contains(list, "cli vault") || !strings.Contains(list, `"first"`) || !strings.Contains(list, "genesis") {
		t.Fatalf("list output: %s", list)
	}
	files := c.mustRun(append([]string{"list", "-backup", "2", "-key", c.p("ops.key")}, c.vaultFlags(id)...)...)
	if !strings.Contains(files, "a.txt") || !strings.Contains(files, "sub/b.bin") {
		t.Fatalf("file list: %s", files)
	}
	out = c.mustRun(append([]string{"verify", "-deep"}, c.vaultFlags(id)...)...)
	if !strings.Contains(out, "chain verified: 2 records") || !strings.Contains(out, "every one read and hashed") {
		t.Fatalf("verify output: %s", out)
	}
	to := c.p("out")
	c.mustRun(append([]string{"restore", "-backup", "2", "-key", c.p("escrow.key"), "-to", to}, c.vaultFlags(id)...)...)
	if b, _ := os.ReadFile(filepath.Join(to, "a.txt")); string(b) != "alpha" {
		t.Fatalf("restored a.txt: %q", b)
	}
	c.mustRun(append([]string{"restore", "-backup", "2", "-key", c.p("ops.key"), "-to", c.p("part"), "-path", "sub"}, c.vaultFlags(id)...)...)
	if _, err := os.Stat(filepath.Join(c.p("part"), "a.txt")); err == nil {
		t.Error("a partial restore wrote a file outside the path")
	}
}

func TestUsageAndFailures(t *testing.T) {
	c := newCLI(t)
	c.fails(exitUsage, "keygen", "keygen")
	c.fails(exitUsage, "unknown command", "frobnicate")
	c.fails(exitUsage, "usage")
	c.fails(exitFail, "no such file", "inspect", c.p("nothing"))
	c.fails(exitUsage, "-store and -root are needed", "list")
	c.fails(exitUsage, "dir:PATH", "list", "-store", "ftp://x", "-root", c.p("root.key.pub"))
	if out, _, code := c.run("help"); code != 0 || !strings.Contains(out, "backup [-lock 30d]") {
		t.Errorf("help: %d %q", code, out)
	}
	c.setup()
	// A key file is never overwritten.
	c.fails(exitFail, "exists", "keygen", "root", "-out", c.p("root.key"))
	// A wrong passphrase.
	c.env["KRYPT_PASSPHRASE"] = "not the passphrase"
	c.fails(exitFail, "passphrase", "cert", "-root", c.p("root.key"), "-key", c.p("signer.key.pub"), "-usage", "sign", "-subject", "x", "-out", c.p("x.crt"))
	c.env["KRYPT_PASSPHRASE"] = "a long test passphrase"
	// A first connection to a store needs the vault ID, or an explicit decision.
	id := c.initVault()
	if _, err := os.Stat(c.p("state.json")); err != nil {
		t.Fatal(err)
	}
	other := []string{"list", "-store", "dir:" + c.p("store"), "-root", c.p("root.key.pub"), "-state", c.p("fresh.json")}
	c.fails(exitFail, "give the vault's ID, or allow first use", other...)
	c.mustRun(append(other, "-first-use")...)
	c.mustRun(other...) // bound now
	// The wrong vault ID.
	c.fails(exitFail, "different vault", "list", "-store", "dir:"+c.p("store"), "-root", c.p("root.key.pub"), "-state", c.p("third.json"), "-vault", strings.Repeat("ab", 16))
	c.fails(exitUsage, "all-zero", "list", "-store", "dir:"+c.p("store"), "-root", c.p("root.key.pub"), "-vault", strings.Repeat("0", 32))
	_ = id
}

func TestOnlyTheOwnerReadsAKey(t *testing.T) {
	c := newCLI(t)
	c.mustRun("keygen", "signer", "-out", c.p("k"))
	info, err := os.Stat(c.p("k"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	out := c.mustRun("inspect", c.p("k"))
	if !strings.Contains(out, "ML-DSA-65+Ed25519") || strings.Contains(strings.ToLower(out), "seed") {
		t.Errorf("inspect: %s", out)
	}
}

func TestInspect(t *testing.T) {
	c := newCLI(t)
	c.setup()
	for _, tc := range []struct{ file, want string }{
		{"root.key.pub", "ML-DSA-87+Ed25519"}, {"ops.key.pub", "MLKEM768-X25519"}, {"signer.crt", "alice signer"},
		{"policy.krypt", "accepts"}, {"root.key", "sealed private key"},
	} {
		if out := c.mustRun("inspect", c.p(tc.file)); !strings.Contains(out, tc.want) {
			t.Errorf("%s: %s", tc.file, out)
		}
	}
}

func TestRotationRevocationAndExitCodes(t *testing.T) {
	if testing.Short() {
		t.Skip("each step opens sealed keys")
	}
	c := newCLI(t)
	c.setup()
	id := c.initVault()
	src := c.source()
	sf := []string{"-signer", c.p("signer.key"), "-signer-cert", c.p("signer.crt")}
	vf := c.vaultFlags(id)
	cmd := func(args ...string) []string { return append(append(args, vf...), sf...) }

	c.mustRun(cmd("backup", "-lock", "1h", src)...)
	// A locked backup cannot be deleted.
	c.fails(exitFail, "locked", cmd("delete", "-backup", "2")...)

	// A new recipient, and a rotation to it.
	c.mustRun("keygen", "recipient", "-out", c.p("new.key"))
	c.mustRun("cert", "-root", c.p("root.key"), "-key", c.p("new.key.pub"), "-usage", "recipient", "-subject", "new ops", "-out", c.p("new.crt"))
	out := c.mustRun(cmd("rotate", "recipient", "-old-key", c.p("ops.key"), "-new-cert", c.p("new.crt"))...)
	if !strings.Contains(out, "1 backups wrapped") {
		t.Fatalf("rotate: %s", out)
	}
	c.mustRun(append([]string{"restore", "-backup", "2", "-key", c.p("new.key"), "-to", c.p("by-new")}, vf...)...)

	// The root revokes the signer from record 3; a new signer takes over.
	serial := regexp.MustCompile(`certificate ([0-9a-f]{32})`).FindStringSubmatch(c.mustRun("inspect", c.p("signer.crt")+""))
	_ = serial
	insp := c.mustRun("inspect", c.p("signer.crt"))
	m := regexp.MustCompile(`serial\s+([0-9a-f]{32})`).FindStringSubmatch(insp)
	if m == nil {
		t.Fatalf("no serial in %s", insp)
	}
	c.mustRun("revoke", "-root", c.p("root.key"), "-serial", m[1], "-reason", "compromised", "-from", "5", "-out", c.p("revoked.list"))
	c.mustRun("keygen", "signer", "-out", c.p("signer2.key"))
	c.mustRun("cert", "-root", c.p("root.key"), "-key", c.p("signer2.key.pub"), "-usage", "sign", "-subject", "replacement", "-out", c.p("signer2.crt"))
	// The old signer made records 2 and 3 (backup, rewrap) and 4 (recipients). The
	// next, record 5, is made by the thief.
	c.mustRun(cmd("backup", "-name", "thief's", src)...)
	c.mustRun(append([]string{"rotate", "signer", "-new-key", c.p("signer2.key"), "-new-cert", c.p("signer2.crt"), "-takeover", "-list", c.p("revoked.list")}, vf...)...)
	// Verification now finds record 5 untrusted: exit 3, unless accepted.
	out, errs, code := c.run(append([]string{"verify"}, vf...)...)
	if code != exitUntrusted || !strings.Contains(out, "UNTRUSTED record 5") {
		t.Fatalf("verify: exit %d\n%s%s", code, out, errs)
	}
	if _, _, code := c.run(append([]string{"verify", "-allow-untrusted"}, vf...)...); code != 0 {
		t.Fatalf("verify -allow-untrusted: exit %d", code)
	}
	// The earlier backup still restores.
	c.mustRun(append([]string{"restore", "-backup", "2", "-key", c.p("escrow.key"), "-to", c.p("old")}, vf...)...)
	// And the listing says which records are not trusted.
	if out := c.mustRun(append([]string{"list"}, vf...)...); !strings.Contains(out, "UNTRUSTED") {
		t.Fatalf("list does not mark the untrusted record:\n%s", out)
	}
}

func TestParseDuration(t *testing.T) {
	cases := map[string]bool{"30d": true, "1.5d": true, "12h": true, "90m": true, "": false, "d": false, "-1d": false, "x": false}
	for s, ok := range cases {
		if _, err := parseDuration(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
	if d, _ := parseDuration("2d"); d.Hours() != 48 {
		t.Errorf("2d = %v", d)
	}
}

func TestOutputIsCleaned(t *testing.T) {
	if got := clean("ok \x1b[31mred\x1b[0m\x00 end\n"); strings.ContainsAny(got, "\x1b\x00") {
		t.Fatalf("%q", got)
	}
}

func TestBenchRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("a benchmark")
	}
	c := newCLI(t)
	out := c.mustRun("bench", "-size", "4")
	for _, want := range []string{"ML-DSA-65+Ed25519", "MLKEM768-X25519", "whole vault", "record sizes"} {
		if !strings.Contains(out, want) {
			t.Errorf("bench output lacks %q", want)
		}
	}
}

func TestAnObjectProblemFailsVerify(t *testing.T) {
	c := newCLI(t)
	c.setup()
	id := c.initVault()
	src := c.source()
	c.mustRun(append([]string{"backup", "-signer", c.p("signer.key"), "-signer-cert", c.p("signer.crt"), src}, c.vaultFlags(id)...)...)
	var objs []string
	filepath.WalkDir(filepath.Join(c.p("store"), "objects"), func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			objs = append(objs, p)
		}
		return nil
	})
	if len(objs) < 2 {
		t.Fatalf("%d objects", len(objs))
	}
	orig, _ := os.ReadFile(objs[0])
	bad := bytes.Clone(orig)
	bad[len(bad)/2] ^= 1
	os.WriteFile(objs[0], bad, 0o600)
	// The size is right, so only reading it finds the damage.
	c.mustRun(append([]string{"verify"}, c.vaultFlags(id)...)...)
	c.fails(exitFail, "PROBLEM", append([]string{"verify", "-deep"}, c.vaultFlags(id)...)...)
	os.Remove(objs[0])
	c.fails(exitFail, "is missing", append([]string{"verify"}, c.vaultFlags(id)...)...)
	os.WriteFile(objs[0], orig, 0o600)
	c.mustRun(append([]string{"verify", "-deep"}, c.vaultFlags(id)...)...)
}

func TestAnHTTPSStoreNeedsItsPinAndToken(t *testing.T) {
	c := newCLI(t)
	c.setup()
	base := []string{"list", "-root", c.p("root.key.pub"), "-state", c.p("s.json"), "-store", "https://127.0.0.1:1/v1/vaults/" + strings.Repeat("ab", 16)}
	c.fails(exitUsage, "-pin", base...)
	c.fails(exitUsage, "-pin", append(base, "-pin", "zz")...)
	c.fails(exitUsage, "KRYPT_TOKEN", append(base, "-pin", strings.Repeat("0", 64))...)
	c.env["KRYPT_PIN"] = strings.Repeat("0", 64)
	c.fails(exitUsage, "KRYPT_TOKEN", base...)
}

func TestKeygenAsksTwiceAndInsistsTheyMatch(t *testing.T) {
	c := newCLI(t)
	delete(c.env, "KRYPT_PASSPHRASE")
	answers := []string{"first one", "another one"}
	calls := 0
	c.ask = func(string) ([]byte, error) { calls++; return []byte(answers[(calls-1)%2]), nil }
	c.fails(exitFail, "differ", "keygen", "signer", "-out", c.p("a.key"))
	if _, err := os.Stat(c.p("a.key")); err == nil {
		t.Error("a key was written although the passphrases differ")
	}
	answers[1] = "first one"
	calls = 0
	c.mustRun("keygen", "signer", "-out", c.p("b.key"))
	if calls != 2 {
		t.Errorf("the passphrase was asked for %d times", calls)
	}
	// And a command that only opens a key asks once.
	calls = 0
	c.ask = func(string) ([]byte, error) { calls++; return []byte("first one"), nil }
	c.mustRun("inspect", c.p("b.key"))
	if calls != 0 {
		t.Errorf("inspect asked for a passphrase")
	}
}

func TestVersionNamesTheProgram(t *testing.T) {
	c := newCLI(t)
	for _, arg := range []string{"--version", "-version", "version"} {
		out, _, code := c.run(arg)
		if code != 0 || !strings.HasPrefix(out, "krypt ") {
			t.Errorf("%s: exit %d, output %q", arg, code, out)
		}
	}
}
