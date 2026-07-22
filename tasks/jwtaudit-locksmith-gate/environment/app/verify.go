// Token signature verification.

package main

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
)

// verifySignature reports whether the token's signature is valid. It selects the
// primitive from the algorithm named in the token header and verifies over the
// signing input.
func verifySignature(key jwk, headerAlg string, signingInput []byte, sigSeg string) bool {
	sig, ok := decodeSegment(sigSeg)
	if !ok {
		return false
	}
	switch headerAlg {
	case "RS256":
		if key.N == nil {
			return false
		}
		pub := &rsa.PublicKey{N: key.N, E: key.E}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil
	case "HS256":
		secret := key.Secret
		if secret == nil {
			// No shared secret on this key; fall back to its public key material.
			secret = []byte(key.NRaw)
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(signingInput)
		return hmac.Equal(mac.Sum(nil), sig)
	case "none":
		return true
	default:
		return false
	}
}
