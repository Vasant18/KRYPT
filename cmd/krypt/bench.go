package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/store/dirstore"
	"github.com/Vasant18/krypt/stream"
	"github.com/Vasant18/krypt/suite"
	"github.com/Vasant18/krypt/vault"
)

// measure runs fn until it has run for about a third of a second and returns
// the time of one run.
func measure(fn func()) time.Duration {
	fn()
	n := 1
	for {
		start := time.Now()
		for range n {
			fn()
		}
		if el := time.Since(start); el >= 300*time.Millisecond || n >= 1<<20 {
			return el / time.Duration(n)
		}
		n *= 2
	}
}

func dur(d time.Duration) string {
	switch {
	case d < time.Microsecond:
		return fmt.Sprintf("%d ns", d.Nanoseconds())
	case d < time.Millisecond:
		return fmt.Sprintf("%.1f µs", float64(d)/float64(time.Microsecond))
	case d < time.Second:
		return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
	}
	return fmt.Sprintf("%.2f s", d.Seconds())
}

func cmdBench(e *env, args []string) error {
	fs := newFlags(e, "bench")
	mib := fs.Int("size", 64, "MiB of data for the throughput runs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	defer tw.Flush()

	fmt.Fprintln(tw, "signatures\tkey generation\tsign\tverify\tpublic key\tsignature")
	msg := make([]byte, 512)
	for _, s := range []suite.Sig{suite.Ed25519, suite.MLDSA65Ed25519, suite.MLDSA87Ed25519} {
		k, err := sign.Generate(s)
		if err != nil {
			return err
		}
		sig, _ := k.Sign("krypt bench", msg)
		pub := k.Public()
		gen := measure(func() { sign.Generate(s) })
		sg := measure(func() { k.Sign("krypt bench", msg) })
		vf := measure(func() { pub.Verify("krypt bench", msg, sig) })
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d B\t%d B\n", s, dur(gen), dur(sg), dur(vf), len(pub.Bytes()), len(sig))
	}

	fmt.Fprintln(tw, "\nkey encapsulation\tkey generation\twrap a 32-byte key\tunwrap\tpublic key\twrapped key")
	secret := make([]byte, 32)
	for _, s := range []suite.KEM{suite.X25519, suite.XWing} {
		k, err := kem.Generate(s)
		if err != nil {
			return err
		}
		w, _ := kem.Wrap(k.Public(), []byte("info"), secret)
		gen := measure(func() { kem.Generate(s) })
		wr := measure(func() { kem.Wrap(k.Public(), []byte("info"), secret) })
		un := measure(func() { kem.Unwrap(k, []byte("info"), w) })
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d B\t%d B\n", s, dur(gen), dur(wr), dur(un), len(k.Public().Bytes()), len(w))
	}

	// Encryption alone, in memory.
	data := make([]byte, 16<<20)
	rand.Read(data)
	key := make([]byte, 32)
	var sealed bytes.Buffer
	stream.Seal(&sealed, bytes.NewReader(data), key, nil)
	seal := measure(func() { stream.Seal(io.Discard, bytes.NewReader(data), key, nil) })
	open := measure(func() {
		r, _ := stream.NewReader(bytes.NewReader(sealed.Bytes()), key, nil)
		io.Copy(io.Discard, r)
	})
	rate := func(n int, d time.Duration) string { return fmt.Sprintf("%.0f MB/s", float64(n)/1e6/d.Seconds()) }
	fmt.Fprintf(tw, "\nsegmented AES-256-GCM, 16 MiB\tseal\topen\n\t%s\t%s\n", rate(len(data), seal), rate(len(data), open))

	// A whole vault: backup and restore through a directory store.
	tmp, err := os.MkdirTemp("", "krypt-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	setup, err := benchVault(tmp)
	if err != nil {
		return err
	}
	src := filepath.Join(tmp, "src")
	files := 64
	per := *mib << 20 / files
	for i := range files {
		p := filepath.Join(src, fmt.Sprintf("d%02d", i%8), fmt.Sprintf("f%03d", i))
		os.MkdirAll(filepath.Dir(p), 0o700)
		b := make([]byte, per)
		rand.Read(b)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return err
		}
	}
	ctx := context.Background()
	start := time.Now()
	res, err := setup.v.Backup(ctx, src, vault.BackupOptions{Signer: setup.signer.Key, SignerCert: setup.signer.Cert, Name: "bench", TempDir: tmp})
	if err != nil {
		return err
	}
	backup := time.Since(start)
	start = time.Now()
	if _, err := setup.v.Restore(ctx, res.ID, vault.RestoreOptions{Key: setup.recip, Target: filepath.Join(tmp, "out")}); err != nil {
		return err
	}
	restore := time.Since(start)
	st, _ := setup.v.Open(ctx)
	start = time.Now()
	setup.v.CheckObjects(ctx, st, true)
	deep := time.Since(start)
	total := int(res.Bytes)
	fmt.Fprintf(tw, "\nwhole vault, %d files, %s\tbackup\trestore\tdeep verify\n\t%s\t%s\t%s\n", files, size(res.Bytes), rate(total, backup), rate(total, restore), rate(total, deep))
	fmt.Fprintf(tw, "\nrecord sizes\tgenesis\tbackup of 64 files, 2 recipients\n")
	var g, b int
	if recs, err := setup.v.Store.Records(ctx, 1); err == nil && len(recs) == 2 {
		g, b = len(recs[0]), len(recs[1])
	}
	fmt.Fprintf(tw, "\t%d B\t%d B\n", g, b)
	return nil
}

type benchSetup struct {
	v      *vault.Vault
	signer vault.Signer
	recip  *kem.PrivateKey
}

func benchVault(dir string) (*benchSetup, error) {
	root, err := sign.Generate(suite.MLDSA87Ed25519)
	if err != nil {
		return nil, err
	}
	sk, err := sign.Generate(suite.MLDSA65Ed25519)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	sc, err := cert.Issue(root, "bench signer", cert.UsageSign, sk.Public().Bytes(), now.Add(-time.Hour), now.AddDate(0, 0, 1))
	if err != nil {
		return nil, err
	}
	var rcerts []*cert.Certificate
	var first *kem.PrivateKey
	for i := range 2 {
		rk, err := kem.Generate(suite.XWing)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			first = rk
		}
		rc, err := cert.Issue(root, fmt.Sprintf("bench recipient %d", i), cert.UsageRecipient, rk.Public().Bytes(), now.Add(-time.Hour), now.AddDate(0, 0, 1))
		if err != nil {
			return nil, err
		}
		rcerts = append(rcerts, rc)
	}
	doc, err := cert.NewPolicyDoc(root, 1, now, suite.Default())
	if err != nil {
		return nil, err
	}
	ds, err := dirstore.Open(filepath.Join(dir, "vault"))
	if err != nil {
		return nil, err
	}
	var id chain.VaultID
	rand.Read(id[:])
	v := &vault.Vault{Store: ds, Root: root.Public(), ID: id}
	if _, err := v.Init(context.Background(), vault.InitOptions{Name: "bench", Policy: doc, Signer: sk, SignerCert: sc, Recipients: rcerts, Vault: id}); err != nil {
		return nil, err
	}
	return &benchSetup{v: v, signer: vault.Signer{Cert: sc, Key: sk}, recip: first}, nil
}

var _ = flag.ErrHelp
