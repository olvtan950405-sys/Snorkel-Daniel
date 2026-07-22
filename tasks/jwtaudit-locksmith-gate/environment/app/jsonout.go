// Canonical JSON emitter for the audit report.
//
// Top-level keys are written in ascending code-point order (issuer, now, ok,
// orphan_leases, summary, tokens); each token object's keys are written as id, jti,
// kid, status, subject; summary keys are emitted sorted. Separators are compact and
// there is exactly one trailing newline, so the same report always serializes to the
// same bytes.

package main

import (
	"os"
	"sort"
	"strconv"
	"strings"
)

type tokResult struct {
	ID      string
	Jti     string
	Kid     string
	Subject string
	Status  string
}

type report struct {
	Issuer  string
	Now     int64
	Ok      bool
	Orphans []string
	Summary map[string]int
	Tokens  []tokResult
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
	b.WriteString(`{"issuer":`)
	writeJSONString(&b, r.Issuer)
	b.WriteString(`,"now":`)
	b.WriteString(strconv.FormatInt(r.Now, 10))
	b.WriteString(`,"ok":`)
	if r.Ok {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}

	b.WriteString(`,"orphan_leases":[`)
	for i, j := range r.Orphans {
		if i > 0 {
			b.WriteByte(',')
		}
		writeJSONString(&b, j)
	}

	b.WriteString(`],"summary":{`)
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

	b.WriteString(`},"tokens":[`)
	for i, t := range r.Tokens {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":`)
		writeJSONString(&b, t.ID)
		b.WriteString(`,"jti":`)
		writeJSONString(&b, t.Jti)
		b.WriteString(`,"kid":`)
		writeJSONString(&b, t.Kid)
		b.WriteString(`,"status":`)
		writeJSONString(&b, t.Status)
		b.WriteString(`,"subject":`)
		writeJSONString(&b, t.Subject)
		b.WriteByte('}')
	}
	b.WriteString("]}\n")
	os.Stdout.WriteString(b.String())
}
