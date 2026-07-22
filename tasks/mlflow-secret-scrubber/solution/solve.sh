#!/usr/bin/env bash
set -euo pipefail

# Repairs the two modules the migration shim got wrong:
#   - classify.go : fold the `preview` route onto the GA route and tolerate a
#                   trailing slash before matching, so preview artifact and tag
#                   endpoints are recognized instead of leaking as unknown/generic.
#   - redact.go   : make the placeholder a deterministic SHA-256 of the value;
#                   complete the presigned-parameter set; and test tag keys by
#                   case-insensitive substring instead of an exact match.
# main.go and jsonio.go are already correct.

cd "${APP_DIR:-/app}"

cat > classify.go <<'EOF_classify'
// Endpoint classification.

package main

import "strings"

// canonPath folds a request path to its canonical MLflow route: it drops a single
// trailing slash and rewrites the `preview` route onto the GA route.
func canonPath(path string) string {
	p := path
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = p[:len(p)-1]
	}
	if strings.HasPrefix(p, "/api/2.0/preview/mlflow-artifacts") {
		p = "/api/2.0/mlflow-artifacts" + p[len("/api/2.0/preview/mlflow-artifacts"):]
	} else if strings.HasPrefix(p, "/api/2.0/preview/mlflow") {
		p = "/api/2.0/mlflow" + p[len("/api/2.0/preview/mlflow"):]
	}
	return p
}

// classify returns the kind of a captured request from its URL path: one of
// "artifact", "tag", "generic", or "unknown". See the contract for the rules.
func classify(path string) string {
	p := canonPath(path)
	if strings.HasPrefix(p, "/api/2.0/mlflow-artifacts/") {
		return "artifact"
	}
	if p == "/api/2.0/mlflow/runs/set-tag" || p == "/api/2.0/mlflow/runs/log-batch" {
		return "tag"
	}
	if strings.HasPrefix(p, "/api/2.0/mlflow/") {
		return "generic"
	}
	return "unknown"
}
EOF_classify

cat > redact.go <<'EOF_redact'
// Redaction policy: which fields are secret, and how a secret value is replaced.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// placeholder returns the deterministic redaction token for a secret value: the
// first 12 hex characters of the SHA-256 of the value. Identical values always
// redact identically, and the output is stable across runs.
func placeholder(v string) string {
	sum := sha256.Sum256([]byte(v))
	return "<REDACTED:" + hex.EncodeToString(sum[:])[:12] + ">"
}

// isSecretHeader reports whether a header carries a credential and must be
// redacted on every request.
func isSecretHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "x-api-key", "x-mlflow-token":
		return true
	}
	return false
}

// isSecretQueryParam reports whether a query parameter is a presigned-URL secret
// that must be redacted on artifact requests.
func isSecretQueryParam(name string) bool {
	switch strings.ToLower(name) {
	case "x-amz-signature", "x-amz-credential", "x-amz-security-token",
		"x-goog-signature", "x-goog-credential",
		"signature", "sig", "awsaccesskeyid":
		return true
	}
	return false
}

// isSensitiveTagKey reports whether a run tag holds a secret and its value must be
// redacted on tag requests.
func isSensitiveTagKey(key string) bool {
	k := strings.ToLower(key)
	for _, needle := range []string{"token", "secret", "password", "passwd",
		"credential", "apikey", "api_key", "access_key", "private_key"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

// redactHeaders lower-cases every header name and redacts the values of secret
// headers. It returns the header object and the number of values redacted.
func redactHeaders(h map[string]string) (map[string]interface{}, int) {
	out := map[string]interface{}{}
	n := 0
	for name, val := range h {
		lname := strings.ToLower(name)
		if isSecretHeader(name) {
			out[lname] = placeholder(val)
			n++
		} else {
			out[lname] = val
		}
	}
	return out, n
}

// redactQuery redacts presigned-URL secrets in the query, but only on artifact
// requests. It returns the query object and the number of values redacted.
func redactQuery(q map[string]string, kind string) (map[string]interface{}, int) {
	out := map[string]interface{}{}
	n := 0
	for name, val := range q {
		if kind == "artifact" && isSecretQueryParam(name) {
			out[name] = placeholder(val)
			n++
		} else {
			out[name] = val
		}
	}
	return out, n
}

// redactBody redacts sensitive run-tag values, but only on tag requests. It
// returns the (possibly mutated) body and the number of values redacted.
func redactBody(body interface{}, kind string) (interface{}, int) {
	if kind != "tag" {
		return body, 0
	}
	m, ok := body.(map[string]interface{})
	if !ok {
		return body, 0
	}
	n := 0
	if tags, ok := m["tags"].([]interface{}); ok {
		for _, t := range tags {
			if tm, ok := t.(map[string]interface{}); ok {
				if redactTag(tm) {
					n++
				}
			}
		}
	} else if _, hasKey := m["key"]; hasKey {
		if redactTag(m) {
			n++
		}
	}
	return m, n
}

// redactTag redacts the value of a {"key","value"} tag object in place when the
// key is sensitive, reporting whether it redacted.
func redactTag(tm map[string]interface{}) bool {
	key, ok := tm["key"].(string)
	if !ok {
		return false
	}
	val, ok := tm["value"].(string)
	if !ok {
		return false
	}
	if isSensitiveTagKey(key) {
		tm["value"] = placeholder(val)
		return true
	}
	return false
}
EOF_redact

# Rebuild so /app/bin/mlgate reflects the repaired sources.
make -C "${APP_DIR:-/app}"
