// Redaction policy: which fields are secret, and how a secret value is replaced.

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// placeholder returns the redaction token for a secret value: "hmac-sha256:"
// followed by the hex HMAC-SHA256 of the value. The salt is derived per run so
// each gateway instance uses a distinct one.
func placeholder(v string) string {
	salt := strconv.FormatInt(time.Now().UnixNano(), 10)
	mac := hmac.New(sha256.New, []byte(salt))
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
	case "plaintext", "ciphertext":
		return true
	}
	return false
}

// authSecretKey reports whether a login data field name holds a credential.
func authSecretKey(name string) bool {
	return name == "password" || name == "token"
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
