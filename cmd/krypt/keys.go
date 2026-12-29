package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/krypt/cert"
	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/armor"
	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/keyfile"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

// passphrase reads a key file's passphrase from KRYPT_PASSPHRASE, or asks for
// it on the terminal without echoing it.
func (e *env) passphrase(prompt string) ([]byte, error) {
	if p := e.getenv("KRYPT_PASSPHRASE"); p != "" {
		return []byte(p), nil
	}
	if e.ask != nil {
		return e.ask(prompt)
	}
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return nil, errors.New("set KRYPT_PASSPHRASE: there is no terminal to ask on")
	}
	defer tty.Close()
	fmt.Fprint(e.err, prompt)
	off := exec.Command("stty", "-echo")
	off.Stdin = tty
	if err := off.Run(); err == nil {
		defer func() {
			on := exec.Command("stty", "echo")
			on.Stdin = tty
			on.Run()
			fmt.Fprintln(e.err)
		}()
	}
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil && line == "" {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

func readFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (e *env) signingKey(path string) (*sign.PrivateKey, error) {
	text, err := readFile(path)
	if err != nil {
		return nil, err
	}
	pass, err := e.passphrase("passphrase for " + path + ": ")
	if err != nil {
		return nil, err
	}
	return keyfile.OpenSigning(text, pass)
}

func (e *env) recipientKey(path string) (*kem.PrivateKey, error) {
	text, err := readFile(path)
	if err != nil {
		return nil, err
	}
	pass, err := e.passphrase("passphrase for " + path + ": ")
	if err != nil {
		return nil, err
	}
	return keyfile.OpenRecipient(text, pass)
}

func readSigningPublic(path string) (*sign.PublicKey, error) {
	text, err := readFile(path)
	if err != nil {
		return nil, err
	}
	b, err := armor.DecodeAs(armor.SigningPublic, text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return sign.ParsePublicKey(b)
}

func readRecipientPublic(path string) (*kem.PublicKey, error) {
	text, err := readFile(path)
	if err != nil {
		return nil, err
	}
	b, err := armor.DecodeAs(armor.RecipientPublic, text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return kem.ParsePublicKey(b)
}

func readCert(path string) (*cert.Certificate, error) {
	text, err := readFile(path)
	if err != nil {
		return nil, err
	}
	b, err := armor.DecodeAs(armor.Certificate, text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert.Parse(b)
}

func readList(path string) (*cert.List, error) {
	text, err := readFile(path)
	if err != nil {
		return nil, err
	}
	b, err := armor.DecodeAs(armor.Revocations, text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert.ParseList(b)
}

func readPolicy(path string) (*cert.PolicyDoc, error) {
	text, err := readFile(path)
	if err != nil {
		return nil, err
	}
	b, err := armor.DecodeAs(armor.SuitePolicy, text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert.ParsePolicyDoc(b)
}

// writeNew writes a file that must not exist yet.
func writeNew(path string, data []byte) error {
	return keyfile.Write(path, data)
}

func cmdKeygen(e *env, args []string) error {
	if len(args) == 0 {
		return usageError{"keygen needs a kind: root, signer or recipient"}
	}
	kind, args := args[0], args[1:]
	fs := newFlags(e, "keygen")
	out := fs.String("out", "", "where to write the sealed private key (the public key goes to OUT.pub)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		return usageError{"keygen KIND -out FILE"}
	}
	pass, err := e.passphrase("new passphrase: ")
	if err != nil {
		return err
	}
	if e.getenv("KRYPT_PASSPHRASE") == "" {
		again, err := e.passphrase("again: ")
		if err != nil || string(again) != string(pass) {
			return errors.New("the passphrases differ")
		}
	}
	var private, public []byte
	switch kind {
	case "root", "signer":
		scheme := suite.MLDSA65Ed25519
		if kind == "root" {
			scheme = suite.MLDSA87Ed25519
		}
		k, err := sign.Generate(scheme)
		if err != nil {
			return err
		}
		if private, err = keyfile.SealSigning(k, pass); err != nil {
			return err
		}
		public = armor.Encode(armor.SigningPublic, k.Public().Bytes())
		defer fmt.Fprintf(e.out, "%s key %s (%s)\n", kind, k.Public().ID(), scheme)
	case "recipient":
		k, err := kem.Generate(suite.XWing)
		if err != nil {
			return err
		}
		if private, err = keyfile.SealRecipient(k, pass); err != nil {
			return err
		}
		public = armor.Encode(armor.RecipientPublic, k.Public().Bytes())
		defer fmt.Fprintf(e.out, "recipient key %s (%s)\n", k.Public().ID(), suite.XWing)
	default:
		return usageError{"the kind of key is root, signer or recipient"}
	}
	if err := writeNew(*out, private); err != nil {
		return err
	}
	if err := os.WriteFile(*out+".pub", public, 0o644); err != nil {
		return err
	}
	return nil
}

// parseDays reads "30d", "12h", "90m" or a plain Go duration.
func parseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		d, err := strconv.ParseFloat(n, 64)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("%q is not a duration", s)
		}
		return time.Duration(d * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%q is not a duration", s)
	}
	return d, nil
}

func cmdCert(e *env, args []string) error {
	fs := newFlags(e, "cert")
	rootKey := fs.String("root", "", "the root's sealed private key")
	pub := fs.String("key", "", "the public key to certify (a .pub file)")
	usage := fs.String("usage", "", "sign or recipient")
	subject := fs.String("subject", "", "who the key belongs to")
	days := fs.Int("days", 365, "how long it is valid")
	out := fs.String("out", "", "where to write the certificate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rootKey == "" || *pub == "" || *usage == "" || *subject == "" || *out == "" {
		return usageError{"cert -root KEY -key PUB -usage sign|recipient -subject NAME [-days N] -out FILE"}
	}
	root, err := e.signingKey(*rootKey)
	if err != nil {
		return err
	}
	var key []byte
	var u cert.Usage
	switch *usage {
	case "sign":
		k, err := readSigningPublic(*pub)
		if err != nil {
			return err
		}
		key, u = k.Bytes(), cert.UsageSign
	case "recipient":
		k, err := readRecipientPublic(*pub)
		if err != nil {
			return err
		}
		key, u = k.Bytes(), cert.UsageRecipient
	default:
		return usageError{"the usage is sign or recipient"}
	}
	now := time.Now()
	c, err := cert.Issue(root, *subject, u, key, now.Add(-time.Hour), now.AddDate(0, 0, *days))
	if err != nil {
		return err
	}
	if err := writeNew(*out, armor.Encode(armor.Certificate, c.Bytes())); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "certificate %s for %s (%s), valid until %s\n", c.Serial, quote(c.Subject), c.Usage, time.Unix(c.NotAfter, 0).UTC().Format("2006-01-02"))
	return nil
}

func cmdPolicy(e *env, args []string) error {
	fs := newFlags(e, "policy")
	rootKey := fs.String("root", "", "the root's sealed private key")
	number := fs.Uint64("number", 1, "the policy's number; each must be higher than the last")
	out := fs.String("out", "", "where to write the policy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rootKey == "" || *out == "" {
		return usageError{"policy -root KEY [-number N] -out FILE"}
	}
	root, err := e.signingKey(*rootKey)
	if err != nil {
		return err
	}
	d, err := cert.NewPolicyDoc(root, *number, time.Now(), suite.Default())
	if err != nil {
		return err
	}
	if err := writeNew(*out, armor.Encode(armor.SuitePolicy, d.Bytes())); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "policy %d: %s\n", d.Number, d.Policy)
	return nil
}

func cmdRevoke(e *env, args []string) error {
	fs := newFlags(e, "revoke")
	rootKey := fs.String("root", "", "the root's sealed private key")
	serial := fs.String("serial", "", "the certificate's serial")
	reason := fs.String("reason", "", "retired or compromised")
	from := fs.Uint64("from", 0, "the first record the certificate is not trusted for")
	number := fs.Uint64("number", 0, "the list's number (one more than the previous list's)")
	previous := fs.String("previous", "", "the previous list, whose entries are kept")
	out := fs.String("out", "", "where to write the list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rootKey == "" || *serial == "" || *reason == "" || *from == 0 || *out == "" {
		return usageError{"revoke -root KEY -serial S -reason retired|compromised -from N [-number N] [-previous FILE] -out FILE"}
	}
	s, err := cert.ParseSerial(*serial)
	if err != nil {
		return err
	}
	var r cert.Reason
	switch *reason {
	case "retired":
		r = cert.Retired
	case "compromised":
		r = cert.Compromised
	default:
		return usageError{"the reason is retired or compromised"}
	}
	root, err := e.signingKey(*rootKey)
	if err != nil {
		return err
	}
	entries := []cert.Entry{{Serial: s, Reason: r, From: *from}}
	n := *number
	if *previous != "" {
		old, err := readList(*previous)
		if err != nil {
			return err
		}
		if err := old.Check(root.Public(), suite.Default()); err != nil {
			return err
		}
		set := cert.Revocations{}
		set.Add(old)
		set.AddEntry(entries[0])
		entries = entries[:0]
		for _, en := range set {
			entries = append(entries, en)
		}
		if n == 0 {
			n = old.Number + 1
		}
	}
	if n == 0 {
		n = 1
	}
	l, err := cert.NewList(root, n, time.Now(), entries)
	if err != nil {
		return err
	}
	if *previous != "" {
		old, _ := readList(*previous)
		if err := l.Extends(old); err != nil {
			return err
		}
	}
	if err := writeNew(*out, armor.Encode(armor.Revocations, l.Bytes())); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "revocation list %d, %d entries\n", l.Number, len(l.Entries))
	return nil
}

func cmdInspect(e *env, args []string) error {
	if len(args) != 1 {
		return usageError{"inspect FILE"}
	}
	text, err := readFile(args[0])
	if err != nil {
		return err
	}
	kind, b, err := armor.Decode(text)
	if err != nil {
		return err
	}
	switch kind {
	case armor.SigningPublic:
		k, err := sign.ParsePublicKey(b)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "signing public key\n  scheme  %s\n  key ID  %s\n", k.Scheme, k.ID())
	case armor.RecipientPublic:
		k, err := kem.ParsePublicKey(b)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "recipient public key\n  scheme  %s\n  key ID  %s\n", k.Scheme, k.ID())
	case armor.SigningPrivate, armor.RecipientPrivate:
		which, pub, err := keyfile.PublicOf(text)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "sealed private key (%s); its public key:\n", kind)
		var id sign.KeyID
		if which == armor.SigningPublic {
			k, err := sign.ParsePublicKey(pub)
			if err != nil {
				return err
			}
			id = k.ID()
			fmt.Fprintf(e.out, "  scheme  %s\n", k.Scheme)
		} else {
			k, err := kem.ParsePublicKey(pub)
			if err != nil {
				return err
			}
			id = k.ID()
			fmt.Fprintf(e.out, "  scheme  %s\n", k.Scheme)
		}
		fmt.Fprintf(e.out, "  key ID  %s\n", id)
	case armor.Certificate:
		c, err := cert.Parse(b)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "certificate\n  serial   %s\n  subject  %s\n  usage    %s\n  valid    %s to %s\n  issuer   %s\n",
			c.Serial, quote(c.Subject), c.Usage, time.Unix(c.NotBefore, 0).UTC().Format(time.RFC3339), time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339), c.Issuer)
	case armor.Revocations:
		l, err := cert.ParseList(b)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "revocation list %d, %s\n", l.Number, time.Unix(l.Time, 0).UTC().Format(time.RFC3339))
		for _, en := range l.Entries {
			fmt.Fprintf(e.out, "  %s  %s from record %d\n", en.Serial, en.Reason, en.From)
		}
	case armor.SuitePolicy:
		d, err := cert.ParsePolicyDoc(b)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "policy %d, %s\n  accepts %s\n", d.Number, time.Unix(d.Time, 0).UTC().Format(time.RFC3339), d.Policy)
	case armor.Record:
		r, err := chain.ParseRecord(b)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "record %d of vault %s: %s at %s, signed by %s\n", r.Seq, r.Vault, r.Kind, time.Unix(r.Time, 0).UTC().Format(time.RFC3339), r.Signer)
	default:
		return fmt.Errorf("%q is not a KRYPT object", kind)
	}
	return nil
}

// fingerprint is a short stable label for output.
func fingerprint(b []byte) string {
	s := sha256.Sum256(b)
	return fmt.Sprintf("%x", s[:6])
}
