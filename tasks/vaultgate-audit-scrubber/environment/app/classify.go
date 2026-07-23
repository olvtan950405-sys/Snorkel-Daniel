// Mount classification.

package main

import "strings"

// classify returns the kind of a captured event from its Vault path: one of
// "kv", "auth", "transit", "sys", or "unknown". See the contract for the rules.
func classify(path string) string {
	p := path
	if strings.HasPrefix(p, "secret/data/") || strings.HasPrefix(p, "secret/metadata/") {
		return "kv"
	}
	if strings.HasPrefix(p, "auth/") {
		return "auth"
	}
	if strings.HasPrefix(p, "transit/") {
		return "transit"
	}
	if strings.HasPrefix(p, "sys/") {
		return "sys"
	}
	return "unknown"
}
