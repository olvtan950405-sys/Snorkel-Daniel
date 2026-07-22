#!/usr/bin/env bash
set -euo pipefail

# Repairs the four modules the half-finished rewrite left wrong:
#   - probe.go  : enforce the FFprobe validity rules the shipped code skipped
#                 (nb_streams must equal the stream count; exactly one video stream).
#   - canon.go  : canonicalize with duration_ms in milliseconds and streams sorted by
#                 index, so the probe digest is stable and matches what signers signed.
#   - attest.go : bind the attestation message to the full edge (source and target),
#                 not just the segment, so a signature cannot carry to another edge.
#   - merkle.go : RFC 6962 hashing — domain-separated leaves/interior and the
#                 largest-power-of-two split.
# b64.go, graphml.go, keyring.go, jsonout.go, and main.go are already correct.

cd "${APP_DIR:-/app}"

cat > probe.go <<'EOF_probe'
// FFprobe record parsing and validation.
//
// Each relayed segment has an FFprobe summary under PROBES_DIR. This loads that record
// and decides whether it is a valid MPEG-TS relay probe. The streams are returned in
// file order; canonicalization is responsible for ordering them (see canon.go).
//
// See /app/docs/attest-contract.md for the full validity rules.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type streamRec struct {
	index    int64
	codecTyp string
	codecNm  string
	packets  int64
	bytes    int64
}

type probe struct {
	segment  string
	durMicro int64
	size     int64
	streams  []streamRec
}

func pStr(m map[string]json.RawMessage, k string) (string, bool) {
	rm, ok := m[k]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(rm, &s) != nil {
		return "", false
	}
	return s, true
}

// asInt accepts a JSON integer only (not a string, boolean, or fractional number).
func asInt(rm json.RawMessage) (int64, bool) {
	dec := json.NewDecoder(strings.NewReader(string(rm)))
	dec.UseNumber()
	var v interface{}
	if dec.Decode(&v) != nil {
		return 0, false
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := num.Int64()
	if err != nil {
		return 0, false
	}
	return i, true
}

func pInt(m map[string]json.RawMessage, k string) (int64, bool) {
	rm, ok := m[k]
	if !ok {
		return 0, false
	}
	return asInt(rm)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSize(rm json.RawMessage) (int64, bool) {
	if v, ok := asInt(rm); ok {
		if v >= 0 {
			return v, true
		}
		return 0, false
	}
	var s string
	if json.Unmarshal(rm, &s) == nil && allDigits(s) {
		n, err := strconv.ParseInt(s, 10, 64)
		if err == nil {
			return n, true
		}
	}
	return 0, false
}

// durationMicros validates the six-digit FFprobe duration string and returns the exact
// total microseconds.
func durationMicros(s string) (int64, bool) {
	dot := strings.IndexByte(s, '.')
	if dot <= 0 || dot != len(s)-7 {
		return 0, false
	}
	intPart, frac := s[:dot], s[dot+1:]
	if !allDigits(intPart) || len(frac) != 6 || !allDigits(frac) {
		return 0, false
	}
	sec, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return 0, false
	}
	us, err := strconv.ParseInt(frac, 10, 64)
	if err != nil {
		return 0, false
	}
	return sec*1_000_000 + us, true
}

func isPermutation(streams []streamRec) bool {
	n := len(streams)
	seen := make([]bool, n)
	for _, s := range streams {
		if s.index < 0 || s.index >= int64(n) || seen[s.index] {
			return false
		}
		seen[s.index] = true
	}
	return true
}

func loadProbe(dir, segment string) (probe, bool) {
	var pr probe
	pr.segment = segment

	data, err := os.ReadFile(filepath.Join(dir, segment+".json"))
	if err != nil {
		return pr, false
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return pr, false
	}

	if seg, ok := pStr(top, "segment"); !ok || seg != segment {
		return pr, false
	}

	frm, ok := top["format"]
	if !ok {
		return pr, false
	}
	var fmtObj map[string]json.RawMessage
	if json.Unmarshal(frm, &fmtObj) != nil {
		return pr, false
	}
	if name, ok := pStr(fmtObj, "format_name"); !ok || name != "mpegts" {
		return pr, false
	}
	dur, ok := pStr(fmtObj, "duration")
	if !ok {
		return pr, false
	}
	micros, ok := durationMicros(dur)
	if !ok {
		return pr, false
	}
	pr.durMicro = micros

	szRaw, present := fmtObj["size"]
	if !present {
		return pr, false
	}
	size, ok := parseSize(szRaw)
	if !ok {
		return pr, false
	}
	pr.size = size

	nb, ok := pInt(fmtObj, "nb_streams")
	if !ok {
		return pr, false
	}

	streamsRaw, present := top["streams"]
	if !present {
		return pr, false
	}
	var arr []json.RawMessage
	if json.Unmarshal(streamsRaw, &arr) != nil || len(arr) == 0 {
		return pr, false
	}
	var streams []streamRec
	for _, sraw := range arr {
		var sm map[string]json.RawMessage
		if json.Unmarshal(sraw, &sm) != nil {
			return pr, false
		}
		idx, ok := pInt(sm, "index")
		if !ok {
			return pr, false
		}
		ct, ok := pStr(sm, "codec_type")
		if !ok || (ct != "video" && ct != "audio") {
			return pr, false
		}
		cn, ok := pStr(sm, "codec_name")
		if !ok || cn == "" {
			return pr, false
		}
		pk, ok := pInt(sm, "packets")
		if !ok || pk < 0 {
			return pr, false
		}
		by, ok := pInt(sm, "bytes")
		if !ok || by < 0 {
			return pr, false
		}
		streams = append(streams, streamRec{index: idx, codecTyp: ct, codecNm: cn, packets: pk, bytes: by})
	}
	if nb != int64(len(streams)) {
		return pr, false
	}
	if !isPermutation(streams) {
		return pr, false
	}
	videos := 0
	for _, s := range streams {
		if s.codecTyp == "video" {
			videos++
		}
	}
	if videos != 1 {
		return pr, false
	}

	pr.streams = streams
	return pr, true
}
EOF_probe

cat > canon.go <<'EOF_canon'
// Deterministic canonicalization of a probe record and its digest.
//
// The canonical descriptor is a compact, key-sorted JSON object; its SHA-256 is the
// probe digest bound into the edge attestation message. The exact descriptor layout
// (field names, ordering, and the duration_ms unit) is fixed by
// /app/docs/attest-contract.md.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

func canonicalProbe(p probe) []byte {
	streams := make([]streamRec, len(p.streams))
	copy(streams, p.streams)
	sort.Slice(streams, func(i, j int) bool { return streams[i].index < streams[j].index })

	var b strings.Builder
	b.WriteString(`{"duration_ms":`)
	b.WriteString(strconv.FormatInt(p.durMicro/1000, 10))
	b.WriteString(`,"format":"mpegts","segment":`)
	writeJSONString(&b, p.segment)
	b.WriteString(`,"size":`)
	b.WriteString(strconv.FormatInt(p.size, 10))
	b.WriteString(`,"streams":[`)
	for i, s := range streams {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"bytes":`)
		b.WriteString(strconv.FormatInt(s.bytes, 10))
		b.WriteString(`,"codec":`)
		writeJSONString(&b, s.codecNm)
		b.WriteString(`,"index":`)
		b.WriteString(strconv.FormatInt(s.index, 10))
		b.WriteString(`,"packets":`)
		b.WriteString(strconv.FormatInt(s.packets, 10))
		b.WriteString(`,"type":`)
		writeJSONString(&b, s.codecTyp)
		b.WriteByte('}')
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

// probeDigestHex is the lowercase hex SHA-256 of the canonical probe descriptor.
func probeDigestHex(p probe) string {
	h := sha256.Sum256(canonicalProbe(p))
	return hex.EncodeToString(h[:])
}
EOF_canon

cat > attest.go <<'EOF_attest'
// Edge attestation message construction and signature verification.
//
// The attestation message is the exact byte string a relay signs for an edge; the
// signature is verified against it with the signer's Ed25519 key. The message binds
// the signer to the whole edge — its endpoints and probed content — so a signature
// never carries over to a different edge. See /app/docs/attest-contract.md for the
// exact seven-line layout.

package main

import "crypto/ed25519"

func attestationMessage(network string, e edge, digestHex string) []byte {
	return []byte("relaycast-attest-v1\n" +
		network + "\n" +
		e.id + "\n" +
		e.source + "\n" +
		e.target + "\n" +
		e.segment + "\n" +
		digestHex + "\n")
}

func verifyEdgeSig(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}
EOF_attest

cat > merkle.go <<'EOF_merkle'
// Merkle tree over the attested edges.
//
// The attested edges' attestation messages are folded into a single root using RFC
// 6962 hashing: domain-separated leaves and interior nodes, and a largest-power-of-two
// split. See /app/docs/attest-contract.md.

package main

import (
	"crypto/sha256"
	"encoding/hex"
)

// largestPow2Below returns the largest power of two strictly less than n (n >= 2).
func largestPow2Below(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func mth(leaves [][]byte) []byte {
	n := len(leaves)
	if n == 0 {
		h := sha256.Sum256(nil)
		return h[:]
	}
	if n == 1 {
		h := sha256.New()
		h.Write([]byte{0x00})
		h.Write(leaves[0])
		return h.Sum(nil)
	}
	k := largestPow2Below(n)
	left := mth(leaves[:k])
	right := mth(leaves[k:])
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// merkleRootHex is the lowercase hex Merkle root of the ordered leaf inputs.
func merkleRootHex(leaves [][]byte) string {
	return hex.EncodeToString(mth(leaves))
}
EOF_merkle

# Rebuild so /app/bin/attestgate reflects the repaired sources.
make -C "${APP_DIR:-/app}"
