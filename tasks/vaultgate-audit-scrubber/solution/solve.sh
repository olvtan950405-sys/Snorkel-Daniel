#!/usr/bin/env bash
set -euo pipefail

# Repairs the two modules the migration shim got wrong:
#   - classify.go : fold the secondary mount aliases (`kv/` -> `secret/` and
#                   `crypto/` -> `transit/`) and drop a trailing slash before
#                   matching, so KV and Transit calls on their alias mounts are
#                   recognized instead of leaking as unknown.
#   - redact.go   : key the placeholder with the fixed device salt (deterministic
#                   HMAC-SHA256); complete the Transit field set (key, context);
#                   and test auth credential keys by case-insensitive substring.
# main.go and jsonio.go are already correct.

cd "${APP_DIR:-/app}"

cat > classify.go <<'EOF_classify'
// Mount classification.

package main

import "strings"

// canonPath folds a Vault request path to its canonical mount route: it drops a
// single trailing slash and rewrites the secondary mount aliases (`kv/` and
// `crypto/`) onto their primary mounts (`secret/` and `transit/`).
func canonPath(path string) string {
	p := path
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = p[:len(p)-1]
	}
	if strings.HasPrefix(p, "kv/") {
		p = "secret/" + p[len("kv/"):]
	} else if strings.HasPrefix(p, "crypto/") {
		p = "transit/" + p[len("crypto/"):]
	}
	return p
}

// classify returns the kind of a captured event from its Vault path: one of
// "kv", "auth", "transit", "sys", or "unknown". See the contract for the rules.
func classify(path string) string {
	p := canonPath(path)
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
EOF_classify

cat > redact.go <<'EOF_redact'
// Redaction policy: which fields are secret, and how a secret value is replaced.

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// hmacKey is the audit device's fixed HMAC-SHA256 salt.
var hmacKey = []byte("vaultgate-audit-hmac-key-v1")

// placeholder returns the deterministic redaction token for a secret value:
// "hmac-sha256:" followed by the lower-case hex HMAC-SHA256 of the value keyed with
// the fixed device salt. Identical values always redact identically; the token
// never derives from a clock, counter, or random source.
func placeholder(v string) string {
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write([]byte(v))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// isSecretHeader reports whether a header carries a token and must be redacted on
// every event kind.
func isSecretHeader(name string) bool {
	switch strings.ToLower(name) {
	case "x-vault-token", "authorization", "x-vault-wrapping-token":
		return true
	}
	return false
}

// transitSecretKey reports whether a Transit data field name holds secret material.
func transitSecretKey(name string) bool {
	switch strings.ToLower(name) {
	case "plaintext", "ciphertext", "key", "context":
		return true
	}
	return false
}

// authSecretKey reports whether a login data field name holds a credential, tested
// case-insensitively by substring.
func authSecretKey(name string) bool {
	k := strings.ToLower(name)
	for _, needle := range []string{"password", "secret_id", "token", "passcode", "private_key"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

// redactHeaders lower-cases every header name and redacts each value of a secret
// header. Header values are arrays of strings. It returns the header object and the
// number of individual values redacted.
func redactHeaders(v interface{}) (map[string]interface{}, int) {
	out := map[string]interface{}{}
	n := 0
	m, ok := v.(map[string]interface{})
	if !ok {
		return out, 0
	}
	for name, raw := range m {
		lname := strings.ToLower(name)
		arr, ok := raw.([]interface{})
		if !ok {
			out[lname] = raw
			continue
		}
		secret := isSecretHeader(name)
		vals := make([]interface{}, len(arr))
		for i, el := range arr {
			if s, ok := el.(string); ok && secret {
				vals[i] = placeholder(s)
				n++
			} else {
				vals[i] = el
			}
		}
		out[lname] = vals
	}
	return out, n
}

// redactAuth redacts the client_token and accessor of an event's auth object on
// every kind, leaving all other auth fields intact. It returns the auth value
// (object, or the original null) and the number of values redacted.
func redactAuth(v interface{}) (interface{}, int) {
	m, ok := v.(map[string]interface{})
	if !ok {
		return v, 0
	}
	n := 0
	for _, key := range []string{"client_token", "accessor"} {
		if s, ok := m[key].(string); ok {
			m[key] = placeholder(s)
			n++
		}
	}
	return m, n
}

// redactData redacts secret material in an event's data payload according to the
// event kind. It returns the (possibly mutated) data and the number of values
// redacted.
func redactData(v interface{}, kind string) (interface{}, int) {
	m, ok := v.(map[string]interface{})
	if !ok {
		return v, 0
	}
	n := 0
	switch kind {
	case "kv":
		// KV v2 nests the stored secret one level down under "data".
		if inner, ok := m["data"].(map[string]interface{}); ok {
			for k, val := range inner {
				if s, ok := val.(string); ok {
					inner[k] = placeholder(s)
					n++
				}
			}
		}
	case "transit":
		for k, val := range m {
			if s, ok := val.(string); ok && transitSecretKey(k) {
				m[k] = placeholder(s)
				n++
			}
		}
	case "auth":
		for k, val := range m {
			if s, ok := val.(string); ok && authSecretKey(k) {
				m[k] = placeholder(s)
				n++
			}
		}
	}
	return m, n
}
EOF_redact

# Rebuild so /app/bin/vaultgate reflects the repaired sources.
make -C "${APP_DIR:-/app}"
