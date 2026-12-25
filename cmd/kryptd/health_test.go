package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/server"
)

// serveHealth starts a TLS server with the given curves, answering /healthz.
func serveHealth(t *testing.T, curves []tls.CurveID) (addr, certPath, pin string) {
	t.Helper()
	return serveHandler(t, curves, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
}

func serveHandler(t *testing.T, curves []tls.CurveID, h http.HandlerFunc) (addr, certPath, pin string) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "s.crt"), filepath.Join(dir, "s.key")
	leaf, err := server.NewCertificate(certPath, keyPath, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := server.LoadCertificate(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := server.TLSConfig(cert)
	if curves != nil {
		cfg.CurvePreferences = curves
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, TLSConfig: cfg}
	go srv.Serve(tls.NewListener(ln, cfg))
	t.Cleanup(func() { srv.Close() })
	p := server.Pin(leaf)
	return ln.Addr().String(), certPath, hex.EncodeToString(p[:])
}

func TestHealthIsOkOnlyOverThePinnedPostQuantumConnection(t *testing.T) {
	addr, certPath, pin := serveHealth(t, nil)
	var out, errb bytes.Buffer
	if err := run([]string{"health", "-addr", addr, "-pin", pin}, &out, &errb); err != nil || out.String() != "ok\n" {
		t.Fatalf("with the pin: %v %q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"health", "-addr", addr, "-cert", certPath}, &out, &errb); err != nil || out.String() != "ok\n" {
		t.Fatalf("with the certificate: %v %q", err, out.String())
	}
	if err := run([]string{"health", "-addr", addr, "-pin", strings.Repeat("00", 32)}, &out, &errb); err == nil {
		t.Error("a wrong pin was accepted")
	}
	if err := run([]string{"health", "-addr", addr}, &out, &errb); err == nil {
		t.Error("no pin or certificate was accepted")
	}
	if err := run([]string{"health", "-addr", addr, "-pin", pin, "-cert", certPath}, &out, &errb); err == nil {
		t.Error("a pin and a certificate together were accepted")
	}
	if err := run([]string{"health", "-addr", addr, "-pin", "zz"}, &out, &errb); err == nil {
		t.Error("a pin that is not hexadecimal was accepted")
	}
}

func TestHealthRefusesAServerThatIsNotPostQuantum(t *testing.T) {
	addr, _, pin := serveHealth(t, []tls.CurveID{tls.X25519})
	var out, errb bytes.Buffer
	if err := run([]string{"health", "-addr", addr, "-pin", pin, "-timeout", "3s"}, &out, &errb); err == nil {
		t.Fatal("a classical-only server was called healthy")
	}
}

func TestHealthReportsAServerThatIsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	var out, errb bytes.Buffer
	if err := run([]string{"health", "-addr", addr, "-pin", strings.Repeat("00", 32), "-timeout", "2s"}, &out, &errb); err == nil {
		t.Fatal("a closed port was called healthy")
	}
}

func TestHealthIsNotOkOnAnErrorOrAnotherAnswer(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"an error status": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("ok\n"))
		},
		"another body": func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("fine\n")) },
	} {
		addr, _, pin := serveHandler(t, nil, h)
		var out, errb bytes.Buffer
		if err := run([]string{"health", "-addr", addr, "-pin", pin}, &out, &errb); err == nil || out.Len() != 0 {
			t.Errorf("%s was called healthy: %v %q", name, err, out.String())
		}
	}
}
