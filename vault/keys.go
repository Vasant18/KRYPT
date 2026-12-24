package vault

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
)

// objectKey is the key of one object, derived from the backup's data key, so
// a key that leaks opens one object and not the backup. Object 0 is the tree.
func objectKey(dataKey []byte, index uint32) ([]byte, error) {
	return hkdf.Key(sha256.New, dataKey, nil, fmt.Sprintf("krypt object key v1 %d", index), 32)
}

// objectBind is what a stream is bound to: its vault, its backup and its place
// in the backup, so an object cannot be moved anywhere else and still open.
func objectBind(v chain.VaultID, b chain.BackupID, index uint32) []byte {
	out := append([]byte("krypt object v1\x00"), v[:]...)
	out = append(out, b[:]...)
	return binary.BigEndian.AppendUint32(out, index)
}

// wrapInfo is what a wrapped data key is bound to.
func wrapInfo(v chain.VaultID, b chain.BackupID, recipient cert.Serial) []byte {
	out := append([]byte("krypt data key v1\x00"), v[:]...)
	out = append(out, b[:]...)
	return append(out, recipient[:]...)
}
