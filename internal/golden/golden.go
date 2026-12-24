// Package golden pins an encoding to a fixed digest in tests. Run with
// KRYPT_GOLDEN=print to see the digests to paste after a deliberate format
// change.
package golden

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// Check fails t unless sha256(b) is want.
func Check(t *testing.T, name string, b []byte, want string) {
	t.Helper()
	sum := sha256.Sum256(b)
	got := hex.EncodeToString(sum[:])
	if os.Getenv("KRYPT_GOLDEN") == "print" {
		t.Logf("golden %s = %q (%d bytes)", name, got, len(b))
		return
	}
	if got != want {
		t.Errorf("golden %s: digest %s, want %s (%d bytes); the encoding changed", name, got, want, len(b))
	}
}
