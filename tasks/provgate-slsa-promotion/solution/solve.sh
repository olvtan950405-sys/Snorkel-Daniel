#!/usr/bin/env bash
set -euo pipefail

# Repairs the four modules the conflicted rebase left broken:
#   - semver.go     : compare versions numerically field by field, not lexically.
#   - hash.go       : hash artifacts with an argv exec (no shell), closing the
#                     command-injection hole in sha256File.
#   - provenance.go : sign/verify over the lines *before* the signature line.
#   - main.go       : resolve the merge conflict into the contract's gate order and
#                     restore the builder-allowlist, artifact, and version stages.
# jsonout.go and sign.go are already correct.

cd "${APP_DIR:-/app}"

cat > semver.go <<'EOF_semver'
// Version comparison for MAJOR.MINOR.PATCH strings.

package main

import "strconv"

func parse3(s string) [3]int64 {
	var out [3]int64
	parts := splitDots(s)
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.ParseInt(parts[i], 10, 64)
		out[i] = n
	}
	return out
}

func splitDots(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// semverCmp returns <0, 0, or >0 as a is ordered before, equal to, or after b,
// comparing MAJOR, then MINOR, then PATCH as integers.
func semverCmp(a, b string) int {
	pa := parse3(a)
	pb := parse3(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}
EOF_semver

cat > hash.go <<'EOF_hash'
// Computes artifact digests by driving the system sha256sum, so the digests the
// gate records match exactly what the release audits (`sha256sum -c`) produce.

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// sha256File returns the lower-case hex SHA-256 of the file at path. The path is
// passed as a single argv element, so a name carrying shell metacharacters is
// never interpreted by a shell.
func sha256File(path string) (string, error) {
	out, err := exec.Command("sha256sum", path).Output()
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return "", fmt.Errorf("sha256sum: no output for %q", path)
	}
	return fields[0], nil
}
EOF_hash

cat > provenance.go <<'EOF_prov'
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

	// The signed payload is every line before the signature line.
	var sb strings.Builder
	for _, ln := range lines[:len(lines)-1] {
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
EOF_prov

cat > main.go <<'EOF_main'
// provgate — release promotion verification gate.
//
// Reads the bundle provenance, checks the maintainer signature and the builder
// allowlist, rejects unresolved merge markers, verifies every pinned artifact, and
// enforces the rollback/floor version policy, then prints the canonical verdict.
// See /app/docs/promote-contract.md for the gate order and the response schema.

package main

import (
	"io/fs"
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

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func readPromoted(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "0.0.0"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "promoted ") {
			v := line[len("promoted "):]
			if isVersion(v) {
				return v
			}
			return "0.0.0"
		}
	}
	return "0.0.0"
}

func readAllowedBuilders(path string) map[string]bool {
	set := map[string]bool{}
	data, err := os.ReadFile(path)
	if err != nil {
		return set
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		set[trimmed] = true
	}
	return set
}

func scanConflicts(root string) bool {
	found := false
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "<<<<<<<") || strings.HasPrefix(line, ">>>>>>>") ||
				strings.HasPrefix(line, "|||||||") || line == "=======" {
				found = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

func checkArtifact(bundle string, a artifact) string {
	full := filepath.Join(bundle, a.Path)
	hex, err := sha256File(full)
	if err != nil {
		return "missing"
	}
	info, err := os.Stat(full)
	if err != nil {
		return "missing"
	}
	if info.Size() != a.Size {
		return "size_mismatch"
	}
	if !strings.EqualFold(hex, a.OID) {
		return "sha_mismatch"
	}
	return "ok"
}

func main() {
	if len(os.Args) < 2 {
		os.Stderr.WriteString("usage: provgate <bundle-dir>\n")
		os.Exit(2)
	}
	bundle := os.Args[1]
	keystore := getenvDefault("KEYSTORE_DIR", "/app/data/keystore")
	buildersPath := getenvDefault("ALLOWED_BUILDERS", "/app/data/allowed-builders")
	state := getenvDefault("PROMOTED_STATE", "/app/data/promoted-state")

	promoted := readPromoted(state)

	provPath := filepath.Join(bundle, "provenance")
	if !isRegularFile(provPath) {
		emit(resp{Reason: "provenance_missing", Promoted: promoted})
		return
	}
	text, err := os.ReadFile(provPath)
	if err != nil {
		emit(resp{Reason: "provenance_missing", Promoted: promoted})
		return
	}
	prov, ok := parseProvenance(string(text))
	if !ok {
		emit(resp{Reason: "malformed_provenance", Promoted: promoted})
		return
	}

	pub := filepath.Join(keystore, prov.Signer+".pub")
	if !verifySig(pub, prov.Payload, prov.Signature) {
		emit(resp{Reason: "signature_invalid", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version})
		return
	}
	if !readAllowedBuilders(buildersPath)[prov.Builder] {
		emit(resp{Reason: "untrusted_builder", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version})
		return
	}
	if scanConflicts(bundle) {
		emit(resp{Reason: "conflict_markers", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version})
		return
	}

	arts := make([]artStatus, 0, len(prov.Artifacts))
	bad := false
	for _, a := range prov.Artifacts {
		st := checkArtifact(bundle, a)
		if st != "ok" {
			bad = true
		}
		arts = append(arts, artStatus{Name: a.Name, Status: st})
	}
	sort.Slice(arts, func(i, j int) bool { return arts[i].Name < arts[j].Name })
	if bad {
		emit(resp{Reason: "artifact_mismatch", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version, Artifacts: arts})
		return
	}

	newer := semverCmp(prov.Version, promoted) > 0
	floorOK := semverCmp(promoted, prov.MinPromoted) >= 0
	if !(newer && floorOK) {
		emit(resp{Reason: "version_rejected", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version, Artifacts: arts})
		return
	}

	emit(resp{Ok: true, Reason: "verified", Promoted: promoted, Builder: prov.Builder,
		Signer: prov.Signer, Version: prov.Version, Artifacts: arts})
}
EOF_main

# Rebuild so /app/bin/provgate reflects the repaired sources.
make -C "${APP_DIR:-/app}"
