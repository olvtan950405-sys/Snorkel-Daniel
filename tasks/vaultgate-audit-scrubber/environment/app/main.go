// vaultgate — Vault audit stream scrubber.
//
// Reads a captured HashiCorp Vault audit-device stream (JSON Lines), classifies
// each event by the mount its request hit, redacts secret material according to the
// mount's policy, and prints the whole stream back as one canonical JSON document.
// See /app/docs/audit-contract.md for the classification rules, the redaction
// policy, and the exact output schema.

package main

import (
	"os"
	"strings"
)

// processEvent normalizes and redacts a single captured event, returning the output
// object and the number of values it redacted.
func processEvent(e map[string]interface{}) (map[string]interface{}, int) {
	typ := ""
	if t, ok := e["type"].(string); ok {
		typ = strings.ToLower(t)
	}
	path := ""
	if p, ok := e["path"].(string); ok {
		path = p
	}
	kind := classify(path)

	outHdr, c1 := redactHeaders(e["headers"])
	outAuth, c2 := redactAuth(e["auth"])
	outData, c3 := redactData(e["data"], kind)

	out := map[string]interface{}{
		"id":      e["id"],
		"type":    typ,
		"path":    path,
		"kind":    kind,
		"headers": outHdr,
		"auth":    outAuth,
		"data":    outData,
	}
	return out, c1 + c2 + c3
}

func main() {
	if len(os.Args) < 2 {
		os.Stderr.WriteString("usage: vaultgate <audit-file>\n")
		os.Exit(2)
	}

	entries, err := readCapture(os.Args[1])
	if err != nil {
		os.Stderr.WriteString("vaultgate: " + err.Error() + "\n")
		os.Exit(1)
	}

	kinds := map[string]int{"kv": 0, "auth": 0, "transit": 0, "sys": 0, "unknown": 0}
	total := 0
	out := make([]interface{}, 0, len(entries))
	for _, e := range entries {
		o, c := processEvent(e)
		out = append(out, o)
		kinds[o["kind"].(string)]++
		total += c
	}

	doc := map[string]interface{}{
		"events":     out,
		"kinds":      kinds,
		"redactions": total,
	}
	if err := emit(doc); err != nil {
		os.Stderr.WriteString("vaultgate: " + err.Error() + "\n")
		os.Exit(1)
	}
}
