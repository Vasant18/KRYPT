package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

var unseenRunes = []rune{
	0x00, 0x0d, 0x1b, 0x7f, 0x85,
	0x2800, 0x1d159, 0x3164, 0xfe0f, 0xe0100, 0xe0041,
	0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
	0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
	0x2066, 0x2067, 0x2068, 0x2069,
	0x2028, 0x2029, 0xfeff, 0xe000, 0x0378,
}

func hasUnseen(s string) (rune, bool) {
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if unseen(r) || r == unicode.ReplacementChar {
			return r, true
		}
	}
	return 0, false
}

func TestCleanEscapesEveryUnseenRune(t *testing.T) {
	for _, r := range unseenRunes {
		got := clean("a" + string(r) + "b")
		if !strings.HasPrefix(got, `a\`) || !strings.HasSuffix(got, "b") || strings.ContainsRune(got, r) {
			t.Errorf("clean(U+%04X) = %q", r, got)
		}
	}
	if got := clean("x\ny\tz\xff"); got != `x\x0ay\x09z\xff` {
		t.Errorf("one line: %q", got)
	}
	if got := cleanLines("x\ny"); got != "x\ny" {
		t.Errorf("lines: %q", got)
	}
	for _, r := range []rune{'a', ' ', 0x2801, 0x1d15a, 0x4e16, 0xe9, 0x1f600} {
		if in := "a" + string(r) + "b"; clean(in) != in {
			t.Errorf("U+%04X was changed", r)
		}
	}
}

func TestQuoteEscapesWhatQuotedStringsLeaveRaw(t *testing.T) {
	for _, r := range unseenRunes {
		got := quote("a" + string(r) + "b")
		if _, bad := hasUnseen(got); bad || !strings.HasPrefix(got, `"a`) || !strings.HasSuffix(got, `b"`) {
			t.Errorf("quote(U+%04X) = %q", r, got)
		}
	}
}

func TestListShowsNamesWithBlankCharactersEscaped(t *testing.T) {
	c := newCLI(t)
	c.setup()
	id := c.initVault()
	src := c.source()
	if err := os.WriteFile(filepath.Join(src, "blank\u2800\U0001d159.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.mustRun(append([]string{"backup", "-name", "n\u2800m\u200bx\u202ey", "-signer", c.p("signer.key"), "-signer-cert", c.p("signer.crt"), src}, c.vaultFlags(id)...)...)
	for _, args := range [][]string{{"list"}, {"list", "-backup", "2", "-key", c.p("ops.key")}} {
		out := c.mustRun(append(args, c.vaultFlags(id)...)...)
		if r, bad := hasUnseen(out); bad {
			t.Errorf("%v printed U+%04X: %q", args, r, out)
		}
	}
}
