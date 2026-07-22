// Canonical JSON emitter for the provenance report.
//
// Top-level keys are written in ascending code-point order (edges, merkle_root,
// network, ok, summary); each edge object's keys are written as edge, segment, signer,
// source, status, target; summary keys are emitted sorted. Separators are compact and
// there is exactly one trailing newline, so the same report always serializes to the
// same bytes.

package main

import (
	"os"
	"sort"
	"strconv"
	"strings"
)

type edgeResult struct {
	Edge    string
	Segment string
	Signer  string
	Source  string
	Status  string
	Target  string
}

type report struct {
	Edges      []edgeResult
	MerkleRoot string
	Network    string
	Ok         bool
	Summary    map[string]int
}

func writeJSONString(b *strings.Builder, s string) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

func emit(r report) {
	var b strings.Builder
	b.WriteString(`{"edges":[`)
	for i, e := range r.Edges {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"edge":`)
		writeJSONString(&b, e.Edge)
		b.WriteString(`,"segment":`)
		writeJSONString(&b, e.Segment)
		b.WriteString(`,"signer":`)
		writeJSONString(&b, e.Signer)
		b.WriteString(`,"source":`)
		writeJSONString(&b, e.Source)
		b.WriteString(`,"status":`)
		writeJSONString(&b, e.Status)
		b.WriteString(`,"target":`)
		writeJSONString(&b, e.Target)
		b.WriteByte('}')
	}

	b.WriteString(`],"merkle_root":`)
	writeJSONString(&b, r.MerkleRoot)

	b.WriteString(`,"network":`)
	writeJSONString(&b, r.Network)

	b.WriteString(`,"ok":`)
	if r.Ok {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}

	b.WriteString(`,"summary":{`)
	keys := make([]string, 0, len(r.Summary))
	for k := range r.Summary {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		writeJSONString(&b, k)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(r.Summary[k]))
	}

	b.WriteString("}}\n")
	os.Stdout.WriteString(b.String())
}
