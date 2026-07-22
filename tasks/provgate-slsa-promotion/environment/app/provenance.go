// Provenance parsing and signed-payload reconstruction.

package main

import (
	"strconv"
	"strings"
)

type artifact struct {
	Name string
	Path string
	OID  string
	Size int64
}

type provenance struct {
	Builder     string
	Version     string
	MinPromoted string
	Signer      string
	Signature   string
	Payload     []byte
	Artifacts   []artifact
}

func isVersion(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func isHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// splitKV splits a line into its first whitespace-delimited key and the remainder
// (after the run of separating whitespace). It fails when there is no key or no
// remainder.
func splitKV(line string) (key, rest string, ok bool) {
	i := 0
	for i < len(line) && line[i] != ' ' && line[i] != '\t' {
		i++
	}
	if i == 0 || i >= len(line) {
		return "", "", false
	}
	key = line[:i]
	j := i
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	return key, line[j:], true
}

func parseArtifact(rest string) (artifact, bool) {
	f := strings.Fields(rest)
	if len(f) != 4 {
		return artifact{}, false
	}
	if !strings.HasPrefix(f[2], "sha256:") {
		return artifact{}, false
	}
	oid := f[2][len("sha256:"):]
	if !isHex(oid) {
		return artifact{}, false
	}
	size, err := strconv.ParseInt(f[3], 10, 64)
	if err != nil || size < 0 {
		return artifact{}, false
	}
	return artifact{Name: f[0], Path: f[1], OID: oid, Size: size}, true
}

// parseProvenance parses the provenance text and reconstructs the signed payload.
func parseProvenance(text string) (provenance, bool) {
	var p provenance
	lines := strings.Split(text, "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 1 {
		return p, false
	}

	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "signature ") {
		return p, false
	}
	sig := last[len("signature "):]
	if sig == "" || strings.Contains(sig, " ") {
		return p, false
	}
	p.Signature = sig

	// Reconstruct the signed payload from the provenance lines.
	var sb strings.Builder
	for _, ln := range lines {
		sb.WriteString(ln)
		sb.WriteByte('\n')
	}
	p.Payload = []byte(sb.String())

	haveBuilder, haveVersion, haveMin, haveSigner := false, false, false, false
	for _, line := range lines[:len(lines)-1] {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, rest, ok := splitKV(line)
		if !ok {
			return provenance{}, false
		}
		switch key {
		case "builder":
			p.Builder = rest
			haveBuilder = true
		case "source_version":
			if !isVersion(rest) {
				return provenance{}, false
			}
			p.Version = rest
			haveVersion = true
		case "min_promoted":
			if !isVersion(rest) {
				return provenance{}, false
			}
			p.MinPromoted = rest
			haveMin = true
		case "artifact":
			a, ok := parseArtifact(rest)
			if !ok {
				return provenance{}, false
			}
			p.Artifacts = append(p.Artifacts, a)
		case "signer":
			p.Signer = rest
			haveSigner = true
		default:
			return provenance{}, false
		}
	}
	if !haveBuilder || !haveVersion || !haveMin || !haveSigner {
		return provenance{}, false
	}
	return p, true
}
