// Command krypt is the vault's client and key tool.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/krypt/internal/version"
)

const usage = `krypt: a backup vault with hybrid post-quantum encryption and signatures.

Keys and trust (offline, with the root key):
  keygen root|signer|recipient -out FILE   make a key (FILE sealed, FILE.pub public)
  cert -root KEY -key PUB -usage sign|recipient -subject NAME [-days N] -out FILE
  policy -root KEY [-number N] -out FILE   the suite policy a vault accepts
  revoke -root KEY -serial S -reason retired|compromised -from N [-number N] [-previous FILE] -out FILE
  inspect FILE                             describe a key, certificate, list or policy

A vault (needs -store, -root and -vault, or -first-use the first time):
  init -policy FILE -signer KEY -signer-cert FILE -recipient CERT... [-name NAME]
  backup [-lock 30d] [-name NAME] -signer KEY -signer-cert FILE DIR
  list [-key RECIPIENTKEY -backup ID]
  verify [-deep] [-allow-untrusted]
  restore -backup ID|N -key RECIPIENTKEY -to DIR [-path P]...
  rotate recipient -old-key KEY -new-cert CERT [-drop SERIAL]... -signer KEY -signer-cert FILE
  rotate signer -new-key KEY -new-cert FILE [-signer KEY -signer-cert FILE | -takeover -list FILE]
  publish list|policy FILE -signer KEY -signer-cert FILE
  delete -backup ID... -signer KEY -signer-cert FILE

  bench                                    time the operations
  version                                  print the version (also --version)

Common flags: -store dir:PATH | https://HOST:PORT/v1/vaults/ID, -root FILE.pub,
-vault ID, -first-use, -state FILE, -pin SHA256 (https), and the token in KRYPT_TOKEN.
Passphrases come from KRYPT_PASSPHRASE, or a prompt.
`

// exit codes
const (
	exitOK        = 0
	exitFail      = 1
	exitUsage     = 2
	exitUntrusted = 3
)

type env struct {
	in       io.Reader
	out, err io.Writer
	getenv   func(string) string
	// ask reads a passphrase from the user; the terminal when nil.
	ask func(prompt string) ([]byte, error)
}

func main() {
	e := &env{in: os.Stdin, out: os.Stdout, err: os.Stderr, getenv: os.Getenv}
	os.Exit(run(e, os.Args[1:]))
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func run(e *env, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(e.out, usage)
		if len(args) == 0 {
			return exitUsage
		}
		return exitOK
	}
	if args[0] == "--version" || args[0] == "-version" || args[0] == "version" {
		fmt.Fprintln(e.out, version.String("krypt"))
		return exitOK
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "keygen":
		err = cmdKeygen(e, rest)
	case "cert":
		err = cmdCert(e, rest)
	case "policy":
		err = cmdPolicy(e, rest)
	case "revoke":
		err = cmdRevoke(e, rest)
	case "inspect":
		err = cmdInspect(e, rest)
	case "init":
		err = cmdInit(e, rest)
	case "backup":
		err = cmdBackup(e, rest)
	case "list":
		err = cmdList(e, rest)
	case "verify":
		err = cmdVerify(e, rest)
	case "restore":
		err = cmdRestore(e, rest)
	case "rotate":
		err = cmdRotate(e, rest)
	case "publish":
		err = cmdPublish(e, rest)
	case "delete":
		err = cmdDelete(e, rest)
	case "bench":
		err = cmdBench(e, rest)
	default:
		fmt.Fprintf(e.err, "krypt: unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
	var ue usageError
	var ut untrustedError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &ut):
		fmt.Fprintln(e.err, "krypt:", cleanLines(ut.Error()))
		return exitUntrusted
	case errors.As(err, &ue):
		fmt.Fprintln(e.err, "krypt:", cleanLines(ue.msg))
		return exitUsage
	default:
		fmt.Fprintln(e.err, "krypt:", cleanLines(err.Error()))
		return exitFail
	}
}

// unseen reports runes a reader cannot see or that move or hide text:
// controls, format, separator, private-use and unassigned code points, variation
// selectors and fillers, and the printable ones that draw nothing.
func unseen(r rune) bool {
	// the last two are printable but blank: braille blank, null notehead
	return !unicode.IsPrint(r) || r == 0x2800 || r == 0x1d159 ||
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// clean makes text that may have come from a store, a certificate or a file
// name fit for one line of a terminal: every unseen rune, line break and
// invalid byte is written as \xNN or \u{NNNN}.
func clean(s string) string { return escape(s, false) }

// cleanLines is clean for text that has lines of its own: "\n" stays.
func cleanLines(s string) string { return escape(s, true) }

// quote is s in double quotes, with Go's escapes and then the unseen runes
// that a quoted string leaves raw.
func quote(s string) string { return clean(strconv.Quote(s)) }

func escape(s string, keepNewline bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n' && keepNewline:
			b.WriteByte('\n')
		case unseen(r) && r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unseen(r):
			fmt.Fprintf(&b, `\u{%04x}`, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

type untrustedError struct{ msg string }

func (u untrustedError) Error() string { return u.msg }

// newFlags makes a flag set that reports to the command's stderr.
func newFlags(e *env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.err)
	return fs
}

// multi collects a flag given more than once.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

// parse parses flags that may come before, between or after positional
// arguments, and returns the positional ones.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}
