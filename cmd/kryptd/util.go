package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// loadLeaf parses the first certificate in PEM text.
func loadLeaf(b []byte) (*x509.Certificate, []byte, error) {
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("no certificate found")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	return c, rest, err
}
