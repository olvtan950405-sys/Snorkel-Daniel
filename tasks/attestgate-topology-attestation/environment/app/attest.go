// Edge attestation message construction and signature verification.
//
// The attestation message is the exact byte string a relay signs for an edge; the
// signature is verified against it with the signer's Ed25519 key. The message must
// bind the signer to the whole edge — its endpoints and probed content — so a
// signature never carries over to a different edge. See
// /app/docs/attest-contract.md for the exact seven-line layout.

package main

import "crypto/ed25519"

func attestationMessage(network string, e edge, digestHex string) []byte {
	return []byte("relaycast-attest-v1\n" +
		network + "\n" +
		e.id + "\n" +
		e.segment + "\n" +
		digestHex + "\n")
}

func verifyEdgeSig(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}
