// Ed25519 signature verification against the PEM public keys in the trust store.

package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
)

// verifySig reports whether sigB64 is a valid Ed25519 signature over payload for
// the PEM public key stored at pubPath.
func verifySig(pubPath string, payload []byte, sigB64 string) bool {
	pemBytes, err := os.ReadFile(pubPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false
	}
	edpub, ok := pub.(ed25519.PublicKey)
	if !ok {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return ed25519.Verify(edpub, payload, sig)
}
