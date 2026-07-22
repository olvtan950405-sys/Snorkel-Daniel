// Signer key-ring parsing. Each relay signer publishes a 32-byte Ed25519 public key;
// the ring is loaded into an id-indexed table. An edge is verified with the key its
// signer names here.

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
)

type rawKey struct {
	ID  string `json:"id"`
	Alg string `json:"alg"`
	Key string `json:"key"`
}

type keyRing struct {
	Keys []rawKey `json:"keys"`
}

// loadKeyring reads the key ring and returns an id-indexed table of Ed25519 public
// keys. On any read or parse failure it returns an empty table; every signer is then
// unknown.
func loadKeyring(path string) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var ring keyRing
	if json.Unmarshal(data, &ring) != nil {
		return out
	}
	for _, k := range ring.Keys {
		if k.ID == "" || k.Alg != "ed25519" {
			continue
		}
		if _, seen := out[k.ID]; seen {
			continue // first entry for an id wins
		}
		pub, ok := decodeB64url(k.Key)
		if !ok || len(pub) != ed25519.PublicKeySize {
			continue
		}
		out[k.ID] = ed25519.PublicKey(pub)
	}
	return out
}
