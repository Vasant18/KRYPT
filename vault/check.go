package vault

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/store"
)

// maxProblems bounds how many problems a check lists; it counts the rest.
const maxProblems = 100

// CheckResult says what an object check found.
type CheckResult struct {
	Objects  int
	Bytes    int64
	Problems []string
}

// CheckObjects checks that the store holds every object of every live backup,
// at the size the signed manifest says. With deep it reads each one and checks
// its hash, which needs no key: ciphertext is named by its hash.
func (v *Vault) CheckObjects(ctx context.Context, st *chain.State, deep bool) CheckResult {
	var res CheckResult
	extra := 0
	problem := func(format string, a ...any) {
		if len(res.Problems) < maxProblems {
			res.Problems = append(res.Problems, fmt.Sprintf(format, a...))
		} else {
			extra++
		}
	}
	for _, id := range st.Order {
		b := st.Backups[id]
		if b.Deleted {
			continue
		}
		for i, o := range b.Manifest.Objects {
			if err := ctx.Err(); err != nil {
				problem("the check was stopped: %v", err)
				return res
			}
			res.Objects++
			res.Bytes += int64(o.Size)
			if deep {
				if err := v.hashObject(ctx, o); err != nil {
					problem("backup %s, object %d (%x): %v", id, i, o.Hash[:6], err)
				}
				continue
			}
			size, ok, err := v.Store.HasObject(ctx, store.Hash(o.Hash))
			switch {
			case err != nil:
				problem("backup %s, object %d (%x): %v", id, i, o.Hash[:6], err)
			case !ok:
				problem("backup %s, object %d (%x) is missing", id, i, o.Hash[:6])
			case uint64(size) != o.Size:
				problem("backup %s, object %d (%x) is %d bytes, not %d", id, i, o.Hash[:6], size, o.Size)
			}
		}
	}
	if extra > 0 {
		res.Problems = append(res.Problems, fmt.Sprintf("and %d more", extra))
	}
	return res
}

// hashObject reads an object whole and checks its length and hash.
func (v *Vault) hashObject(ctx context.Context, o chain.Object) error {
	rc, err := v.openObject(ctx, o)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("is missing")
		}
		return err
	}
	defer rc.Close()
	// The reader checks length and hash as it reaches the end.
	_, err = io.Copy(io.Discard, &ctxReader{ctx, rc})
	if err != nil {
		return err
	}
	return nil
}
