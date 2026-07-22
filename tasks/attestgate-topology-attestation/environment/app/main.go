// attestgate — RelayCast signed topology attestation gate.
//
// Loads the GraphML topology, the per-edge FFprobe records, the signer key ring, and
// the per-edge Ed25519 signatures, classifies every edge by the contract's decision
// rules, folds the attested edges into a Merkle root, and prints the canonical JSON
// provenance report. See /app/docs/attest-contract.md for the input formats, the
// decision-rule order, the canonicalization, the attestation message, the Merkle
// construction, and the response schema.

package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func getenvDefault(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// classify decides an edge's status. When the edge is attested it also returns the
// attestation message bytes, which become the edge's Merkle leaf input.
func classify(e edge, probesDir string, keys map[string]ed25519.PublicKey,
	sigsDir, network string) (edgeResult, []byte, bool) {
	r := edgeResult{
		Edge:    e.id,
		Segment: e.segment,
		Signer:  e.signer,
		Source:  e.source,
		Target:  e.target,
	}
	if e.broken {
		r.Status = "broken_edge"
		return r, nil, false
	}
	p, ok := loadProbe(probesDir, e.segment)
	if !ok {
		r.Status = "bad_probe"
		return r, nil, false
	}
	pub, found := keys[e.signer]
	if !found {
		r.Status = "unknown_signer"
		return r, nil, false
	}
	sigRaw, err := os.ReadFile(filepath.Join(sigsDir, e.id+".sig"))
	if err != nil {
		r.Status = "missing_signature"
		return r, nil, false
	}
	sig, ok := decodeB64url(strings.TrimSpace(string(sigRaw)))
	if !ok {
		r.Status = "missing_signature"
		return r, nil, false
	}
	msg := attestationMessage(network, e, probeDigestHex(p))
	if !verifyEdgeSig(pub, msg, sig) {
		r.Status = "bad_signature"
		return r, nil, false
	}
	r.Status = "attested"
	return r, msg, true
}

func main() {
	topoPath := getenvDefault("TOPOLOGY_PATH", "/app/data/topology.graphml")
	probesDir := getenvDefault("PROBES_DIR", "/app/data/probes")
	keyringPath := getenvDefault("KEYRING_PATH", "/app/data/keyring.json")
	sigsDir := getenvDefault("SIGS_DIR", "/app/data/sigs")
	network := getenvDefault("ATTEST_NETWORK", "relaycast-mainnet")

	edges := loadTopology(topoPath)
	keys := loadKeyring(keyringPath)

	sort.Slice(edges, func(i, j int) bool { return edges[i].id < edges[j].id })

	results := make([]edgeResult, 0, len(edges))
	var leaves [][]byte
	for _, e := range edges {
		r, msg, attested := classify(e, probesDir, keys, sigsDir, network)
		results = append(results, r)
		if attested {
			leaves = append(leaves, msg)
		}
	}

	summary := map[string]int{}
	for _, r := range results {
		summary[r.Status]++
	}
	ok := len(results) > 0
	for _, r := range results {
		if r.Status != "attested" {
			ok = false
		}
	}

	emit(report{
		Edges:      results,
		MerkleRoot: merkleRootHex(leaves),
		Network:    network,
		Ok:         ok,
		Summary:    summary,
	})
}
