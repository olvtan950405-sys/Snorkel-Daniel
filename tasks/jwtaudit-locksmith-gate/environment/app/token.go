// Compact JWS parsing and claim extraction.

package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

type compactToken struct {
	raw        string
	headerSeg  string
	payloadSeg string
	sigSeg     string

	alg string
	kid string
	iss string
	sub string
	jti string
	exp int64
	nbf int64

	hasNbf bool
}

func jsonString(m map[string]json.RawMessage, k string) (string, bool) {
	rm, ok := m[k]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(rm, &s) != nil {
		return "", false
	}
	return s, true
}

// parseJSONInt accepts a JSON integer only (not a string, boolean, or fractional
// number).
func parseJSONInt(rm json.RawMessage) (int64, bool) {
	dec := json.NewDecoder(strings.NewReader(string(rm)))
	dec.UseNumber()
	var v interface{}
	if dec.Decode(&v) != nil {
		return 0, false
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := num.Int64()
	if err != nil {
		return 0, false
	}
	return i, true
}

func jsonInt(m map[string]json.RawMessage, k string) (int64, bool) {
	rm, ok := m[k]
	if !ok {
		return 0, false
	}
	return parseJSONInt(rm)
}

// parseToken parses a compact JWS. ok is false for a malformed token.
func parseToken(raw string) (compactToken, bool) {
	var t compactToken
	t.raw = strings.TrimSpace(raw)
	parts := strings.Split(t.raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return t, false
	}
	t.headerSeg, t.payloadSeg, t.sigSeg = parts[0], parts[1], parts[2]

	hb, ok := decodeSegment(parts[0])
	if !ok {
		return t, false
	}
	pb, ok := decodeSegment(parts[1])
	if !ok {
		return t, false
	}
	if _, ok := decodeSegment(parts[2]); !ok {
		return t, false
	}

	var hdr map[string]json.RawMessage
	if json.Unmarshal(hb, &hdr) != nil {
		return t, false
	}
	if t.alg, ok = jsonString(hdr, "alg"); !ok {
		return t, false
	}
	if t.kid, ok = jsonString(hdr, "kid"); !ok {
		return t, false
	}

	var pay map[string]json.RawMessage
	if json.Unmarshal(pb, &pay) != nil {
		return t, false
	}
	if t.iss, ok = jsonString(pay, "iss"); !ok {
		return t, false
	}
	if t.sub, ok = jsonString(pay, "sub"); !ok {
		return t, false
	}
	if t.jti, ok = jsonString(pay, "jti"); !ok {
		return t, false
	}
	if t.exp, ok = jsonInt(pay, "exp"); !ok {
		return t, false
	}
	if rm, present := pay["nbf"]; present {
		v, ok := parseJSONInt(rm)
		if !ok {
			return t, false
		}
		t.nbf, t.hasNbf = v, true
	}
	return t, true
}

// signingInput returns the bytes the token signature covers. It rebuilds them from
// the decoded header and payload so the verifier works from parsed claims.
func signingInput(t compactToken) []byte {
	hb, _ := decodeSegment(t.headerSeg)
	pb, _ := decodeSegment(t.payloadSeg)
	var hdr, pay map[string]interface{}
	_ = json.Unmarshal(hb, &hdr)
	_ = json.Unmarshal(pb, &pay)
	hh, _ := json.Marshal(hdr)
	pp, _ := json.Marshal(pay)
	enc := base64.RawURLEncoding.EncodeToString
	return []byte(enc(hh) + "." + enc(pp))
}
