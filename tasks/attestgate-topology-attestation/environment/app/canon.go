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
	"strconv"
	"strings"
)

func canonicalProbe(p probe) []byte {
	var b strings.Builder
	b.WriteString(`{"duration_ms":`)
	b.WriteString(strconv.FormatInt(p.durMicro/1_000_000, 10))
	b.WriteString(`,"format":"mpegts","segment":`)
	writeJSONString(&b, p.segment)
	b.WriteString(`,"size":`)
	b.WriteString(strconv.FormatInt(p.size, 10))
	b.WriteString(`,"streams":[`)
	for i, s := range p.streams {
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
