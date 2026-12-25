package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Vasant18/krypt/server"
	"github.com/Vasant18/krypt/store/remote"
)

// health asks a running kryptd whether it is well: the same pinned,
// post-quantum-only connection a client makes, then GET /healthz. It is what a
// container or a monitor runs, and exits 0 only when the answer is "ok".
func health(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(errw)
	addr := fs.String("addr", "127.0.0.1:7900", "the address kryptd listens on")
	pinHex := fs.String("pin", "", "the server certificate's SHA-256 (from kryptd pin)")
	certPath := fs.String("cert", "", "the server certificate, instead of -pin")
	wait := fs.Duration("timeout", 5*time.Second, "how long to wait for an answer")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var pin [32]byte
	switch {
	case *pinHex != "" && *certPath != "":
		return errors.New("health: give -pin or -cert, not both")
	case *pinHex != "":
		b, err := hex.DecodeString(strings.TrimSpace(*pinHex))
		if err != nil || len(b) != 32 {
			return errors.New("health: -pin is 64 hexadecimal digits")
		}
		copy(pin[:], b)
	case *certPath != "":
		b, err := os.ReadFile(*certPath)
		if err != nil {
			return err
		}
		leaf, _, err := loadLeaf(b)
		if err != nil {
			return err
		}
		pin = server.Pin(leaf)
	default:
		return errors.New("health: -pin or -cert is needed")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: remote.TLSConfig(pin), DisableKeepAlives: true}}
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+*addr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("health: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		return fmt.Errorf("health: the server answered %d", resp.StatusCode)
	}
	fmt.Fprintln(out, "ok")
	return nil
}
