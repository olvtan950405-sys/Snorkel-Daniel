// JWKS parsing. The published key set is loaded into a kid-indexed table of keys,
// each carrying the algorithm registered for it — the algorithm a token is verified
// under is the one the key declares here, never the one a token's header claims.

package main

import (
	"encoding/json"
	"math/big"
	"os"
)

type jwk struct {
	Kid    string
	Alg    string // "RS256" or "HS256"
	Status string // "active" or "retired"

	// RSA verification material (Alg == "RS256").
	N    *big.Int
	E    int
	NRaw string // the raw base64url modulus as published

	// HMAC secret (Alg == "HS256").
	Secret []byte
}

type rawJWK struct {
	Kid    string `json:"kid"`
	Kty    string `json:"kty"`
	Alg    string `json:"alg"`
	Status string `json:"status"`
	N      string `json:"n"`
	E      string `json:"e"`
	K      string `json:"k"`
}

type jwkSet struct {
	Keys []rawJWK `json:"keys"`
}

// loadJWKS reads the key set and returns a kid-indexed table. On any read or parse
// failure it returns an empty table; every kid is then unknown.
func loadJWKS(path string) map[string]jwk {
	out := map[string]jwk{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var set jwkSet
	if json.Unmarshal(data, &set) != nil {
		return out
	}
	for _, r := range set.Keys {
		if r.Kid == "" {
			continue
		}
		if _, seen := out[r.Kid]; seen {
			continue // first entry for a kid wins
		}
		status := "active"
		if r.Status == "retired" {
			status = "retired"
		}
		switch {
		case r.Kty == "RSA" && r.Alg == "RS256":
			nb, ok := decodeSegment(r.N)
			if !ok {
				continue
			}
			eb, ok := decodeSegment(r.E)
			if !ok || len(eb) == 0 {
				continue
			}
			out[r.Kid] = jwk{
				Kid:    r.Kid,
				Alg:    "RS256",
				Status: status,
				N:      new(big.Int).SetBytes(nb),
				E:      int(new(big.Int).SetBytes(eb).Int64()),
				NRaw:   r.N,
			}
		case r.Kty == "oct" && r.Alg == "HS256":
			kb, ok := decodeSegment(r.K)
			if !ok {
				continue
			}
			out[r.Kid] = jwk{
				Kid:    r.Kid,
				Alg:    "HS256",
				Status: status,
				Secret: kb,
			}
		default:
			continue // unsupported key type/algorithm
		}
	}
	return out
}
