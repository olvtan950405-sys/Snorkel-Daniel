// Canonical JSON emitter.
//
// Keys are written already in ascending code-point order (artifacts, builder, ok,
// promoted, reason, signer, version), with compact separators and one trailing
// newline, so the same verdict always serializes to the same bytes.

package main

import (
	"os"
	"strings"
)

type artStatus struct {
	Name   string
	Status string
}

type resp struct {
	Ok        bool
	Reason    string
	Promoted  string
	Builder   string
	Signer    string
	Version   string
	Artifacts []artStatus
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

func emit(r resp) {
	var b strings.Builder
	b.WriteString(`{"artifacts":[`)
	for i, a := range r.Artifacts {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"name":`)
		writeJSONString(&b, a.Name)
		b.WriteString(`,"status":`)
		writeJSONString(&b, a.Status)
		b.WriteByte('}')
	}
	b.WriteString(`],"builder":`)
	writeJSONString(&b, r.Builder)
	b.WriteString(`,"ok":`)
	if r.Ok {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteString(`,"promoted":`)
	writeJSONString(&b, r.Promoted)
	b.WriteString(`,"reason":`)
	writeJSONString(&b, r.Reason)
	b.WriteString(`,"signer":`)
	writeJSONString(&b, r.Signer)
	b.WriteString(`,"version":`)
	writeJSONString(&b, r.Version)
	b.WriteString("}\n")
	os.Stdout.WriteString(b.String())
}
