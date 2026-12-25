package version

import (
	"strings"
	"testing"
)

func TestStringNamesTheProgramAndTheVersion(t *testing.T) {
	old, oc, od := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = old, oc, od })
	Version, Commit, Date = "v1.2.3", "0123456789abcdef0123", "2026-01-02T03:04:05Z"
	got := String("krypt")
	for _, want := range []string{"krypt v1.2.3", "commit 0123456789ab", "2026-01-02T03:04:05Z", "go1."} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "0123456789abc") {
		t.Errorf("%q shows more than twelve characters of the commit", got)
	}
}

func TestADevelopmentBuildStillSaysWhatItIs(t *testing.T) {
	old, oc, od := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = old, oc, od })
	Version, Commit, Date = "dev", "", ""
	if got := String("kryptd"); !strings.HasPrefix(got, "kryptd dev") {
		t.Errorf("got %q", got)
	}
}
