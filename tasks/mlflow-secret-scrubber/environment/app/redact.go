// Redaction policy: which fields are secret, and how a secret value is replaced.

package main

import (
	"fmt"
	"strings"
	"time"
)

// placeholder returns the redaction token for a secret value. Each redaction is
// tagged so it can be traced in the gateway audit log.
func placeholder(v string) string {
	return fmt.Sprintf("<REDACTED:%012x>", uint64(time.Now().UnixNano())&0xffffffffffff)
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
	case "x-amz-signature", "signature":
		return true
	}
	return false
}

// isSensitiveTagKey reports whether a run tag holds a secret and its value must be
// redacted on tag requests.
func isSensitiveTagKey(key string) bool {
	return key == "password" || key == "token"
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
