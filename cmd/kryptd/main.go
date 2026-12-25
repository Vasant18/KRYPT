// Command kryptd serves vaults over post-quantum TLS. See docs/server-and-tls.md.
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Vasant18/krypt/chain"
	"github.com/Vasant18/krypt/internal/armor"
	"github.com/Vasant18/krypt/internal/version"
	"github.com/Vasant18/krypt/server"
	"github.com/Vasant18/krypt/sign"
)

const usage = `kryptd: a blind store for KRYPT vaults.

  kryptd -dir DIR -vaults FILE -cert FILE -key FILE [-listen ADDR]
  kryptd init-cert -cert FILE -key FILE -host NAME...   make a certificate; prints its pin
  kryptd pin -cert FILE                                 print a certificate's pin
  kryptd health -addr ADDR (-pin HEX | -cert FILE)      ask a running kryptd if it is well
  kryptd --version                                      print the version

The vaults file is JSON, readable by its owner only:
  [{"id": "<32 hex digits>", "root": "root.pub", "reader": "<token>", "writer": "<token>"}]
A vault exists only if listed here, and accepts only records rooted in its root.
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "kryptd:", err)
		os.Exit(1)
	}
}

func run(args []string, out, errw io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "-h", "help", "--help":
			fmt.Fprint(out, usage)
			return nil
		case "init-cert":
			return initCert(args[1:], out, errw)
		case "pin":
			return pin(args[1:], out, errw)
		case "health":
			return health(args[1:], out, errw)
		case "--version", "-version", "version":
			fmt.Fprintln(out, version.String("kryptd"))
			return nil
		}
	}
	return serve(args, out, errw)
}

type multi []string

func (m *multi) String() string     { return fmt.Sprint(*m) }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func initCert(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("init-cert", flag.ContinueOnError)
	fs.SetOutput(errw)
	certPath := fs.String("cert", "", "where to write the certificate")
	keyPath := fs.String("key", "", "where to write its key")
	var hosts multi
	fs.Var(&hosts, "host", "a name or address the server is reached by (repeatable)")
	days := fs.Int("days", 365, "how long it is valid")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *certPath == "" || *keyPath == "" || len(hosts) == 0 {
		return errors.New("init-cert -cert FILE -key FILE -host NAME...")
	}
	c, err := server.NewCertificate(*certPath, *keyPath, hosts, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	p := server.Pin(c)
	fmt.Fprintf(out, "pin %s\n", hex.EncodeToString(p[:]))
	return nil
}

func pin(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(errw)
	certPath := fs.String("cert", "", "the certificate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *certPath == "" {
		return errors.New("pin -cert FILE")
	}
	b, err := os.ReadFile(*certPath)
	if err != nil {
		return err
	}
	cert, _, err := loadLeaf(b)
	if err != nil {
		return err
	}
	p := server.Pin(cert)
	fmt.Fprintf(out, "pin %s\n", hex.EncodeToString(p[:]))
	return nil
}

type vaultEntry struct {
	ID     string `json:"id"`
	Root   string `json:"root"`
	Reader string `json:"reader"`
	Writer string `json:"writer"`
}

// loadVaults reads the vaults file. It must be readable by its owner only: it
// holds the tokens. Root key paths are relative to the file.
func loadVaults(path string) (map[chain.VaultID]server.VaultConfig, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s holds tokens, and its mode is %v: make it readable by its owner only (chmod 600)", path, info.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []vaultEntry
	dec := json.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s lists no vaults", path)
	}
	out := map[chain.VaultID]server.VaultConfig{}
	for i, e := range entries {
		id, err := chain.ParseVaultID(e.ID)
		if err != nil {
			return nil, fmt.Errorf("%s: entry %d: %w", path, i+1, err)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("%s: vault %s is listed twice", path, id)
		}
		rp := e.Root
		if !filepath.IsAbs(rp) {
			rp = filepath.Join(filepath.Dir(path), rp)
		}
		text, err := os.ReadFile(rp)
		if err != nil {
			return nil, fmt.Errorf("%s: vault %s: %w", path, id, err)
		}
		kb, err := armor.DecodeAs(armor.SigningPublic, text)
		if err != nil {
			return nil, fmt.Errorf("%s: vault %s: root key: %w", path, id, err)
		}
		root, err := sign.ParsePublicKey(kb)
		if err != nil {
			return nil, fmt.Errorf("%s: vault %s: root key: %w", path, id, err)
		}
		out[id] = server.VaultConfig{Tokens: server.Tokens{Reader: e.Reader, Writer: e.Writer}, Root: root}
	}
	return out, nil
}

func serve(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("kryptd", flag.ContinueOnError)
	fs.SetOutput(errw)
	dir := fs.String("dir", "", "where vaults are kept")
	vaults := fs.String("vaults", "", "the vaults file")
	certPath := fs.String("cert", "", "the server certificate")
	keyPath := fs.String("key", "", "its key")
	listen := fs.String("listen", "127.0.0.1:7900", "address to listen on")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *vaults == "" || *certPath == "" || *keyPath == "" {
		fmt.Fprint(errw, usage)
		return errors.New("-dir, -vaults, -cert and -key are needed")
	}
	cfgs, err := loadVaults(*vaults)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Config{Dir: *dir, Vaults: cfgs, Log: log.New(errw, "", log.LstdFlags)})
	if err != nil {
		return err
	}
	cert, leaf, err := server.LoadCertificate(*certPath, *keyPath)
	if err != nil {
		return err
	}
	hs := srv.HTTPServer(server.TLSConfig(cert))
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	p := server.Pin(leaf)
	fmt.Fprintf(out, "kryptd listening on %s, %d vaults, pin %s\n", ln.Addr(), len(cfgs), hex.EncodeToString(p[:]))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- hs.Serve(tls.NewListener(ln, hs.TLSConfig)) }()
	select {
	case err := <-done:
		return err
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
