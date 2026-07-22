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

func main() {
	if len(os.Args) < 2 {
		os.Stderr.WriteString("usage: provgate <bundle-dir>\n")
		os.Exit(2)
	}
	bundle := os.Args[1]
	keystore := getenvDefault("KEYSTORE_DIR", "/app/data/keystore")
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

<<<<<<< HEAD
	if scanConflicts(bundle) {
		emit(resp{Reason: "conflict_markers", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version})
		return
	}
	if !verifySig(pub, prov.Payload, prov.Signature) {
		emit(resp{Reason: "signature_invalid", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version})
		return
	}
	emit(resp{Ok: true, Reason: "verified", Promoted: promoted, Builder: prov.Builder,
		Signer: prov.Signer, Version: prov.Version})
=======
	if !verifySig(pub, prov.Payload, prov.Signature) {
		emit(resp{Reason: "signature_invalid", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version})
		return
	}
	if scanConflicts(bundle) {
		emit(resp{Reason: "conflict_markers", Promoted: promoted, Builder: prov.Builder,
			Signer: prov.Signer, Version: prov.Version})
		return
	}
	// TODO(rebase): the builder-allowlist, artifact, and version gates lived on the
	// "split promote checks into staged gates" branch and were lost in the rebase.
	emit(resp{Ok: true, Reason: "verified", Promoted: promoted, Builder: prov.Builder,
		Signer: prov.Signer, Version: prov.Version})
>>>>>>> parent of 9c3af71 (split promote checks into staged gates)
}
