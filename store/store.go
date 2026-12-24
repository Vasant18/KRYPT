// Package store is where a vault's bytes live: encrypted objects named by the
// SHA-256 of their contents, and the chain of records. A store holds only
// ciphertext and signed records, and the client checks everything it returns.
package store

import (
	"context"
	"errors"
	"io"
)

var (
	// ErrConflict is returned by Append when the record does not follow the
	// store's head: someone else appended first, or the record is stale.
	ErrConflict = errors.New("store: the record does not follow the head")
	// ErrNotFound is returned for an object or record that is not there.
	ErrNotFound = errors.New("store: not found")
	// ErrHash is returned when an object's bytes do not hash to its name.
	ErrHash = errors.New("store: the object does not hash to its name")
	// ErrRefused is returned when the store refuses a record or object on its
	// merits: a bad signature, a locked backup, a missing object.
	ErrRefused = errors.New("store: refused")
)

// Hash names an object: the SHA-256 of its bytes.
type Hash [32]byte

// Store is one vault's storage.
type Store interface {
	// PutObject stores size bytes read from r under hash. It checks the bytes
	// hash to the name, and that there are exactly size of them. Putting an
	// object that is already there succeeds.
	PutObject(ctx context.Context, hash Hash, size int64, r io.Reader) error
	// HasObject says whether an object is there, and how long it is.
	HasObject(ctx context.Context, hash Hash) (size int64, ok bool, err error)
	// GetObject opens an object. The caller checks what it reads.
	GetObject(ctx context.Context, hash Hash) (io.ReadCloser, int64, error)
	// Append adds the next record. It returns ErrConflict when the record
	// does not follow the head.
	Append(ctx context.Context, record []byte) error
	// Records returns every record from sequence number from on, in order.
	Records(ctx context.Context, from uint64) ([][]byte, error)
	// Head returns the newest record's sequence number and hash; 0 and the
	// zero hash for an empty vault.
	Head(ctx context.Context) (uint64, [32]byte, error)
}

// Freer is a store that can remove objects, which a vault does only after an
// accepted delete record.
type Freer interface {
	Free(ctx context.Context, hash Hash) error
}
