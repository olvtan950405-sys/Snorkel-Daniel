// mlgate — MLflow request scrubber.
//
// Reads a captured MLflow Tracking REST stream (JSON Lines), classifies each
// request by its endpoint, redacts secret material according to the endpoint's
// policy, and prints the whole stream back as one canonical JSON document.
// See /app/docs/scrubber-contract.md for the classification rules, the redaction
// policy, and the exact output schema.

package main

import (
	"os"
	"strings"
)

// asStringMap coerces a decoded JSON object of string values into a
// map[string]string, dropping any non-string entries. A missing field yields an
// empty map.
func asStringMap(v interface{}) map[string]string {
	out := map[string]string{}
	if m, ok := v.(map[string]interface{}); ok {
		for k, val := range m {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
	}
	return out
}

// processEntry normalizes and redacts a single captured request, returning the
// output object and the number of values it redacted.
func processEntry(e map[string]interface{}) (map[string]interface{}, int) {
	method := ""
	if m, ok := e["method"].(string); ok {
		method = strings.ToUpper(m)
	}
	path := ""
	if p, ok := e["path"].(string); ok {
		path = p
	}
	kind := classify(path)

	outHdr, c1 := redactHeaders(asStringMap(e["headers"]))
	outQry, c2 := redactQuery(asStringMap(e["query"]), kind)
	outBody, c3 := redactBody(e["body"], kind)

	out := map[string]interface{}{
		"seq":     e["seq"],
		"method":  method,
		"path":    path,
		"kind":    kind,
		"headers": outHdr,
		"query":   outQry,
		"body":    outBody,
	}
	return out, c1 + c2 + c3
}

func main() {
	if len(os.Args) < 2 {
		os.Stderr.WriteString("usage: mlgate <capture-file>\n")
		os.Exit(2)
	}

	entries, err := readCapture(os.Args[1])
	if err != nil {
		os.Stderr.WriteString("mlgate: " + err.Error() + "\n")
		os.Exit(1)
	}

	kinds := map[string]int{"artifact": 0, "generic": 0, "tag": 0, "unknown": 0}
	total := 0
	out := make([]interface{}, 0, len(entries))
	for _, e := range entries {
		o, c := processEntry(e)
		out = append(out, o)
		kinds[o["kind"].(string)]++
		total += c
	}

	doc := map[string]interface{}{
		"entries":    out,
		"kinds":      kinds,
		"redactions": total,
	}
	if err := emit(doc); err != nil {
		os.Stderr.WriteString("mlgate: " + err.Error() + "\n")
		os.Exit(1)
	}
}
