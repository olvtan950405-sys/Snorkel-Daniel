// Merkle tree over the attested edges.
//
// The attested edges' attestation messages are folded into a single root. The exact
// construction — leaf and interior hashing and how an odd number of leaves is split —
// is fixed by /app/docs/attest-contract.md (RFC 6962 hashing).

package main

import (
	"crypto/sha256"
	"encoding/hex"
)

func mth(leaves [][]byte) []byte {
	n := len(leaves)
	if n == 0 {
		h := sha256.Sum256(nil)
		return h[:]
	}
	if n == 1 {
		h := sha256.Sum256(leaves[0])
		return h[:]
	}
	k := n / 2
	left := mth(leaves[:k])
	right := mth(leaves[k:])
	h := sha256.New()
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// merkleRootHex is the lowercase hex Merkle root of the ordered leaf inputs.
func merkleRootHex(leaves [][]byte) string {
	return hex.EncodeToString(mth(leaves))
}
