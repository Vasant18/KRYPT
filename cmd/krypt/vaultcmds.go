package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/store"
	"github.com/Vasant18/krypt/store/dirstore"
	"github.com/Vasant18/krypt/store/remote"
	"github.com/Vasant18/krypt/vault"
)

// common are the flags every vault command takes.
type common struct {
	store, root, state, vaultID, pin string
	firstUse                         bool
	revocations                      multi
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.store, "store", "", "dir:PATH, or https://HOST:PORT/v1/vaults/ID")
	fs.StringVar(&c.root, "root", "", "the root's public key (a .pub file)")
	fs.StringVar(&c.state, "state", "", "the state file (default ~/.krypt/state.json)")
	fs.StringVar(&c.vaultID, "vault", "", "the vault's ID")
	fs.StringVar(&c.pin, "pin", "", "the server certificate's SHA-256, for an https store")
	fs.BoolVar(&c.firstUse, "first-use", false, "trust the store's word, once, for which vault this is")
	fs.Var(&c.revocations, "revocations", "a revocation list known from outside (repeatable)")
}

func (c *common) stateFile() (string, error) {
	if c.state != "" {
		return c.state, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("no -state given and no home directory to keep it in")
	}
	return filepath.Join(home, ".krypt", "state.json"), nil
}

// connect builds the vault client the flags describe.
func (c *common) connect(e *env) (*vault.Vault, error) {
	if c.store == "" || c.root == "" {
		return nil, usageError{"-store and -root are needed"}
	}
	if !strings.HasPrefix(c.store, "dir:") && !strings.HasPrefix(c.store, "https://") {
		return nil, usageError{"-store is dir:PATH or an https:// address"}
	}
	root, err := readSigningPublic(c.root)
	if err != nil {
		return nil, err
	}
	v := &vault.Vault{Root: root, FirstUse: c.firstUse}
	if c.vaultID != "" {
		if v.ID, err = chain.ParseVaultID(c.vaultID); err != nil {
			return nil, err
		}
		if v.ID == (chain.VaultID{}) {
			return nil, usageError{"-vault: an all-zero ID is not a vault ID"}
		}
	}
	switch {
	case strings.HasPrefix(c.store, "dir:"):
		path, err := filepath.Abs(strings.TrimPrefix(c.store, "dir:"))
		if err != nil {
			return nil, err
		}
		if v.Store, err = dirstore.Open(path); err != nil {
			return nil, err
		}
		v.Location = "dir:" + path
	case strings.HasPrefix(c.store, "https://"):
		pin := c.pin
		if pin == "" {
			pin = e.getenv("KRYPT_PIN")
		}
		b, err := hex.DecodeString(pin)
		if err != nil || len(b) != 32 {
			return nil, usageError{"an https store needs -pin (or KRYPT_PIN): the server certificate's SHA-256, 64 hex digits"}
		}
		token := e.getenv("KRYPT_TOKEN")
		if token == "" {
			return nil, usageError{"an https store needs the token in KRYPT_TOKEN"}
		}
		cl, err := remote.New(c.store, token, [32]byte(b))
		if err != nil {
			return nil, err
		}
		v.Store, v.Location = cl, strings.TrimSuffix(c.store, "/")
		if v.ID == (chain.VaultID{}) {
			// The address names the vault; a client may take that as its own
			// expectation, since the address is the operator's own input.
			if u, err := url.Parse(c.store); err == nil {
				if id, err := chain.ParseVaultID(filepath.Base(u.Path)); err == nil {
					v.ID = id
				}
			}
		}
	default:
		return nil, usageError{"-store is dir:PATH or an https:// address"}
	}
	path, err := c.stateFile()
	if err != nil {
		return nil, err
	}
	if v.Memory, err = vault.OpenMemory(path); err != nil {
		return nil, err
	}
	for _, p := range c.revocations {
		l, err := readList(p)
		if err != nil {
			return nil, err
		}
		v.Revocations = append(v.Revocations, l)
	}
	return v, nil
}

// signerFlags are the signer's key and certificate.
type signerFlags struct{ key, cert string }

func (s *signerFlags) register(fs *flag.FlagSet, prefix string) {
	fs.StringVar(&s.key, prefix+"signer", "", "the signer's sealed private key")
	fs.StringVar(&s.cert, prefix+"signer-cert", "", "the signer's certificate")
}

func (s *signerFlags) load(e *env) (vault.Signer, error) {
	if s.key == "" || s.cert == "" {
		return vault.Signer{}, usageError{"-signer and -signer-cert are needed"}
	}
	c, err := readCert(s.cert)
	if err != nil {
		return vault.Signer{}, err
	}
	k, err := e.signingKey(s.key)
	if err != nil {
		return vault.Signer{}, err
	}
	return vault.Signer{Cert: c, Key: k}, nil
}

func stamp(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04:05Z") }

func cmdInit(e *env, args []string) error {
	fs := newFlags(e, "init")
	var c common
	c.register(fs)
	var sf signerFlags
	sf.register(fs, "")
	policy := fs.String("policy", "", "the suite policy file (krypt policy)")
	name := fs.String("name", "", "the vault's name")
	var recipients multi
	fs.Var(&recipients, "recipient", "a recipient certificate (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *policy == "" || len(recipients) == 0 {
		return usageError{"init -store S -root ROOT.pub -policy FILE -signer KEY -signer-cert FILE -recipient CERT... [-name NAME]"}
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	doc, err := readPolicy(*policy)
	if err != nil {
		return err
	}
	signer, err := sf.load(e)
	if err != nil {
		return err
	}
	var certs []*cert.Certificate
	for _, p := range recipients {
		rc, err := readCert(p)
		if err != nil {
			return err
		}
		certs = append(certs, rc)
	}
	if *name == "" {
		*name = "vault"
	}
	id, err := v.Init(context.Background(), vault.InitOptions{Name: *name, Policy: doc, Signer: signer.Key, SignerCert: signer.Cert, Recipients: certs, Vault: v.ID})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "vault %s created\nuse it with: -vault %s\n", id, id)
	return nil
}

func cmdBackup(e *env, args []string) error {
	fs := newFlags(e, "backup")
	var c common
	c.register(fs)
	var sf signerFlags
	sf.register(fs, "")
	lock := fs.String("lock", "", "keep the backup from deletion for this long, such as 30d")
	name := fs.String("name", "", "a label for the backup")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"backup [-lock 30d] [-name NAME] -signer KEY -signer-cert FILE DIR"}
	}
	var lockFor time.Duration
	if *lock != "" {
		var err error
		if lockFor, err = parseDuration(*lock); err != nil {
			return err
		}
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	signer, err := sf.load(e)
	if err != nil {
		return err
	}
	res, err := v.Backup(context.Background(), pos[0], vault.BackupOptions{Signer: signer.Key, SignerCert: signer.Cert, Name: *name, Lock: lockFor})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "backup %s as record %d: %d files, %d directories, %s read, %s stored\n",
		res.ID, res.Seq, res.Files, res.Dirs, size(res.Bytes), size(res.Stored))
	for _, s := range res.Skipped {
		fmt.Fprintf(e.out, "  skipped %s\n", clean(s))
	}
	return nil
}

func size(n int64) string {
	const k = 1024
	switch {
	case n < k:
		return fmt.Sprintf("%d B", n)
	case n < k*k:
		return fmt.Sprintf("%.1f KiB", float64(n)/k)
	case n < k*k*k:
		return fmt.Sprintf("%.1f MiB", float64(n)/k/k)
	}
	return fmt.Sprintf("%.2f GiB", float64(n)/k/k/k)
}

// findBackup takes a backup ID in hex, or a record number.
func findBackup(st *chain.State, s string) (chain.BackupID, error) {
	var id chain.BackupID
	if b, err := hex.DecodeString(s); err == nil && len(b) == len(id) {
		copy(id[:], b)
		if _, ok := st.Backups[id]; ok {
			return id, nil
		}
		return id, fmt.Errorf("no backup %s in the vault", s)
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		for _, bid := range st.Order {
			if st.Backups[bid].Seq == n {
				return bid, nil
			}
		}
		return id, fmt.Errorf("record %d is not a backup in the vault", n)
	}
	return id, fmt.Errorf("%q is neither a backup ID nor a record number", s)
}

func cmdList(e *env, args []string) error {
	fs := newFlags(e, "list")
	var c common
	c.register(fs)
	keyPath := fs.String("key", "", "a recipient key, to list a backup's files")
	which := fs.String("backup", "", "the backup to list (ID or record number)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := v.Open(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "vault %s (%q), root %s\nhead: record %d  policy %d  signer %s\n\n",
		st.Vault, clean(st.Name), st.Root.ID(), st.Head.Seq, st.PolicyDoc.Number, st.Signer.Serial)
	fmt.Fprintln(e.out, "records")
	for _, r := range st.Records {
		mark := ""
		if !r.Trusted {
			mark = "  UNTRUSTED: " + clean(r.Why)
		}
		fmt.Fprintf(e.out, "  %4d  %-10s  %s%s\n", r.Seq, r.Kind, stamp(r.Time), mark)
	}
	fmt.Fprintln(e.out, "\nbackups")
	for _, id := range st.Order {
		b := st.Backups[id]
		note := ""
		if b.Deleted {
			note = "  (deleted)"
		} else if b.Manifest.LockUntil != 0 {
			note = "  locked until " + stamp(b.Manifest.LockUntil)
		}
		var total uint64
		for _, o := range b.Manifest.Objects {
			total += o.Size
		}
		fmt.Fprintf(e.out, "  %s  record %-4d %s  %-6s %q%s\n", id, b.Seq, stamp(b.Time), size(int64(total)), clean(b.Manifest.Name), note)
	}
	if *which == "" {
		return nil
	}
	if *keyPath == "" {
		return usageError{"list -backup needs -key, the recipient key that opens it"}
	}
	id, err := findBackup(st, *which)
	if err != nil {
		return err
	}
	key, err := e.recipientKey(*keyPath)
	if err != nil {
		return err
	}
	tree, err := v.Tree(ctx, id, key)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "\nfiles in %s\n", id)
	for _, en := range tree.Entries {
		if en.Dir {
			fmt.Fprintf(e.out, "  %04o  %10s  %s/\n", en.Mode, "", clean(en.Path))
		} else {
			fmt.Fprintf(e.out, "  %04o  %10s  %s\n", en.Mode, size(int64(en.Size)), clean(en.Path))
		}
	}
	return nil
}

func cmdVerify(e *env, args []string) error {
	fs := newFlags(e, "verify")
	var c common
	c.register(fs)
	deep := fs.Bool("deep", false, "also read every object and check its hash")
	allow := fs.Bool("allow-untrusted", false, "exit 0 even if records are untrusted")
	until := fs.Uint64("until", 0, "verify only the first N records")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	ctx := context.Background()
	var st *chain.State
	if *until != 0 {
		st, err = v.OpenUntil(ctx, *until)
	} else {
		st, err = v.Open(ctx)
	}
	if err != nil {
		if st != nil && st.Head.Seq > 0 {
			fmt.Fprintf(e.out, "the chain verifies up to record %d, and not after it\n", st.Head.Seq)
		}
		return err
	}
	fmt.Fprintf(e.out, "chain verified: %d records, %d live backups, head %s\n", st.Head.Seq, liveBackups(st), st.Head.Hash)
	if n := v.Memory.ListNumber(v.Root); n != 0 {
		fmt.Fprintf(e.out, "revocation lists seen from this root: up to number %d\n", n)
	}
	res := v.CheckObjects(ctx, st, *deep)
	fmt.Fprintf(e.out, "objects: %d checked (%s)%s\n", res.Objects, size(res.Bytes), map[bool]string{true: ", every one read and hashed", false: ", by presence and size"}[*deep])
	for _, p := range res.Problems {
		fmt.Fprintf(e.out, "  PROBLEM: %s\n", clean(p))
	}
	if len(res.Problems) > 0 {
		return fmt.Errorf("%d objects are missing or wrong", len(res.Problems))
	}
	if len(st.Untrusted) > 0 {
		for _, u := range st.Untrusted {
			fmt.Fprintf(e.out, "  UNTRUSTED record %d: %s\n", u.Seq, clean(u.Why))
		}
		if !*allow {
			return untrustedError{fmt.Sprintf("%d records are not trusted (they changed nothing); pass -allow-untrusted to accept that", len(st.Untrusted))}
		}
	}
	return nil
}

func liveBackups(st *chain.State) int {
	n := 0
	for _, b := range st.Backups {
		if !b.Deleted {
			n++
		}
	}
	return n
}

func cmdRestore(e *env, args []string) error {
	fs := newFlags(e, "restore")
	var c common
	c.register(fs)
	which := fs.String("backup", "", "the backup (ID or record number)")
	keyPath := fs.String("key", "", "a recipient key")
	to := fs.String("to", "", "the directory to create")
	var paths multi
	fs.Var(&paths, "path", "restore only this path (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *which == "" || *keyPath == "" || *to == "" {
		return usageError{"restore -backup ID|N -key RECIPIENTKEY -to DIR [-path P]..."}
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := v.Open(ctx)
	if err != nil {
		return err
	}
	id, err := findBackup(st, *which)
	if err != nil {
		return err
	}
	key, err := e.recipientKey(*keyPath)
	if err != nil {
		return err
	}
	res, err := v.Restore(ctx, id, vault.RestoreOptions{Key: key, Target: *to, Paths: paths})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "restored %d files and %d directories (%s) to %s\n", res.Files, res.Dirs, size(res.Bytes), *to)
	return nil
}

func cmdRotate(e *env, args []string) error {
	if len(args) == 0 {
		return usageError{"rotate recipient|signer ..."}
	}
	switch args[0] {
	case "recipient":
		return rotateRecipient(e, args[1:])
	case "signer":
		return rotateSigner(e, args[1:])
	}
	return usageError{"rotate recipient|signer ..."}
}

func rotateRecipient(e *env, args []string) error {
	fs := newFlags(e, "rotate recipient")
	var c common
	c.register(fs)
	var sf signerFlags
	sf.register(fs, "")
	oldKey := fs.String("old-key", "", "a recipient key that opens every live backup")
	newCert := fs.String("new-cert", "", "the new recipient's certificate")
	var drop multi
	fs.Var(&drop, "drop", "a recipient serial to stop wrapping new backups to (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *oldKey == "" || *newCert == "" {
		return usageError{"rotate recipient -old-key KEY -new-cert CERT [-drop SERIAL]... -signer KEY -signer-cert FILE"}
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	signer, err := sf.load(e)
	if err != nil {
		return err
	}
	nc, err := readCert(*newCert)
	if err != nil {
		return err
	}
	old, err := e.recipientKey(*oldKey)
	if err != nil {
		return err
	}
	var serials []cert.Serial
	for _, d := range drop {
		s, err := cert.ParseSerial(d)
		if err != nil {
			return err
		}
		serials = append(serials, s)
	}
	n, err := v.RotateRecipient(context.Background(), vault.RotateRecipientOptions{Old: old, New: nc, Drop: serials, Signer: signer})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "%d backups wrapped to %s; future backups go to the new set\n", n, nc.Serial)
	return nil
}

func rotateSigner(e *env, args []string) error {
	fs := newFlags(e, "rotate signer")
	var c common
	c.register(fs)
	var cur signerFlags
	cur.register(fs, "")
	newKey := fs.String("new-key", "", "the new signer's sealed private key")
	newCert := fs.String("new-cert", "", "the new signer's certificate")
	takeover := fs.Bool("takeover", false, "the current signer is revoked: the new one signs the record itself")
	list := fs.String("list", "", "the root's revocation list that revokes the current signer (for a takeover)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *newKey == "" || *newCert == "" {
		return usageError{"rotate signer -new-key KEY -new-cert CERT [-signer KEY -signer-cert FILE | -takeover -list FILE]"}
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	nc, err := readCert(*newCert)
	if err != nil {
		return err
	}
	nk, err := e.signingKey(*newKey)
	if err != nil {
		return err
	}
	o := vault.ChangeSignerOptions{New: vault.Signer{Cert: nc, Key: nk}}
	if *list != "" {
		if o.List, err = readList(*list); err != nil {
			return err
		}
	}
	if !*takeover {
		old, err := cur.load(e)
		if err != nil {
			return err
		}
		o.Old = &old
	}
	if err := v.ChangeSigner(context.Background(), o); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "signer %s installed\n", nc.Serial)
	return nil
}

func cmdPublish(e *env, args []string) error {
	if len(args) < 2 {
		return usageError{"publish list|policy FILE -signer KEY -signer-cert FILE"}
	}
	kind, file, args := args[0], args[1], args[2:]
	fs := newFlags(e, "publish")
	var c common
	c.register(fs)
	var sf signerFlags
	sf.register(fs, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	signer, err := sf.load(e)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch kind {
	case "list":
		l, err := readList(file)
		if err != nil {
			return err
		}
		if err := v.Revoke(ctx, l, signer); err != nil {
			return err
		}
		fmt.Fprintf(e.out, "revocation list %d is in the vault\n", l.Number)
	case "policy":
		d, err := readPolicy(file)
		if err != nil {
			return err
		}
		if err := v.SetPolicy(ctx, d, signer); err != nil {
			return err
		}
		fmt.Fprintf(e.out, "policy %d is in the vault\n", d.Number)
	default:
		return usageError{"publish list|policy FILE"}
	}
	return nil
}

func cmdDelete(e *env, args []string) error {
	fs := newFlags(e, "delete")
	var c common
	c.register(fs)
	var sf signerFlags
	sf.register(fs, "")
	var which multi
	fs.Var(&which, "backup", "a backup to delete (ID or record number; repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(which) == 0 {
		return usageError{"delete -backup ID... -signer KEY -signer-cert FILE"}
	}
	v, err := c.connect(e)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := v.Open(ctx)
	if err != nil {
		return err
	}
	var ids []chain.BackupID
	for _, w := range which {
		id, err := findBackup(st, w)
		if err != nil {
			return err
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	signer, err := sf.load(e)
	if err != nil {
		return err
	}
	freed, err := v.Delete(ctx, ids, signer)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "%d backups deleted", len(ids))
	if _, ok := v.Store.(store.Freer); ok {
		fmt.Fprintf(e.out, ", %d objects freed", freed)
	} else {
		fmt.Fprint(e.out, "; the server frees their objects")
	}
	fmt.Fprintln(e.out)
	return nil
}
