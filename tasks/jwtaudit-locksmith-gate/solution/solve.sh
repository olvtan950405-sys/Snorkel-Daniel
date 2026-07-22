#!/usr/bin/env bash
set -euo pipefail

# Repairs the four modules the conflicted rebase left broken:
#   - token.go   : sign over the header/payload segments exactly as received, not a
#                  re-encoding of the decoded claims.
#   - verify.go  : select the primitive from the key's registered algorithm, never
#                  from the token header; no public-key HMAC fallback, no "none".
#   - lease.go   : authenticate leases over the contract's exact MAC message with a
#                  constant-time compare.
#   - main.go    : resolve the merge into the contract's gate order and restore the
#                  key_retired and wrong_issuer gates.
# b64.go, jwks.go, and jsonout.go are already correct.

cd "${APP_DIR:-/app}"

cat > token.go <<'EOF_token'
// Compact JWS parsing and claim extraction.

package main

import (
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

// signingInput returns the exact bytes the issuer signed: the header and payload
// segments as they appear in the token, joined by a dot.
func signingInput(t compactToken) []byte {
	return []byte(t.headerSeg + "." + t.payloadSeg)
}
EOF_token

cat > verify.go <<'EOF_verify'
// Token signature verification.

package main

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
)

// verifySignature checks the signature under the algorithm registered for the key in
// the JWKS. The token header's declared alg is advisory and never selects the
// primitive or supplies a secret.
func verifySignature(key jwk, headerAlg string, signingInput []byte, sigSeg string) bool {
	sig, ok := decodeSegment(sigSeg)
	if !ok {
		return false
	}
	switch key.Alg {
	case "RS256":
		if key.N == nil {
			return false
		}
		pub := &rsa.PublicKey{N: key.N, E: key.E}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil
	case "HS256":
		mac := hmac.New(sha256.New, key.Secret)
		mac.Write(signingInput)
		return hmac.Equal(mac.Sum(nil), sig)
	default:
		return false
	}
}
EOF_verify

cat > lease.go <<'EOF_lease'
// Sealed lease store parsing and authentication.

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"os"
	"strconv"
	"strings"
)

type leaseRec struct {
	jti      string
	subject  string
	notAfter int64
	mac      string
}

func loadLeases(path string) []leaseRec {
	var out []leaseRec
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		f := strings.Fields(trimmed)
		if len(f) != 5 || f[0] != "lease" {
			continue
		}
		na, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil || na < 0 {
			continue
		}
		out = append(out, leaseRec{jti: f[1], subject: f[2], notAfter: na, mac: f[4]})
	}
	return out
}

// leaseMessage is the exact ASCII the lease seal covers: the first four fields joined
// by single spaces, with no trailing newline.
func leaseMessage(jti, subject string, notAfter int64) []byte {
	return []byte("lease " + jti + " " + subject + " " + strconv.FormatInt(notAfter, 10))
}

func leaseAuthentic(key []byte, r leaseRec) bool {
	want, ok := decodeSegment(r.mac)
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(leaseMessage(r.jti, r.subject, r.notAfter))
	return hmac.Equal(mac.Sum(nil), want)
}
EOF_lease

cat > main.go <<'EOF_main'
// jwtaudit — Locksmith issuance audit gate.
//
// Loads the JWKS, the issued tokens, and the sealed lease store, classifies every
// token by the contract's decision rules, reconciles the leases, and prints the
// canonical JSON report. See /app/docs/audit-contract.md for the input formats, the
// decision-rule order, and the response schema.

package main

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func getenvDefault(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func parseNow(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func listTokens(dir string) []string {
	var out []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jwt") {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func leaseStatus(t compactToken, key []byte, leases []leaseRec) string {
	var candidates []leaseRec
	for _, l := range leases {
		if l.jti == t.jti {
			candidates = append(candidates, l)
		}
	}
	if len(candidates) == 0 {
		return "no_lease"
	}
	var authentic *leaseRec
	for i := range candidates {
		if leaseAuthentic(key, candidates[i]) {
			authentic = &candidates[i]
			break
		}
	}
	if authentic == nil {
		return "lease_forged"
	}
	if authentic.subject == t.sub && authentic.notAfter == t.exp {
		return "active"
	}
	return "lease_mismatch"
}

func classify(t compactToken, ok bool, keys map[string]jwk, issuer string, now int64,
	leaseKey []byte, leases []leaseRec) tokResult {
	if !ok {
		return tokResult{Status: "malformed"}
	}
	r := tokResult{Jti: t.jti, Kid: t.kid, Subject: t.sub}
	key, found := keys[t.kid]
	if !found {
		r.Status = "unknown_kid"
		return r
	}
	if key.Status == "retired" {
		r.Status = "key_retired"
		return r
	}
	if !verifySignature(key, t.alg, signingInput(t), t.sigSeg) {
		r.Status = "bad_signature"
		return r
	}
	if t.iss != issuer {
		r.Status = "wrong_issuer"
		return r
	}
	if t.exp <= now || (t.hasNbf && t.nbf > now) {
		r.Status = "expired"
		return r
	}
	r.Status = leaseStatus(t, leaseKey, leases)
	return r
}

func main() {
	jwksPath := getenvDefault("JWKS_PATH", "/app/data/jwks.json")
	tokensDir := getenvDefault("TOKENS_DIR", "/app/data/tokens")
	leasesPath := getenvDefault("LEASES_PATH", "/app/data/leases")
	leaseKeyPath := getenvDefault("LEASE_KEY", "/app/data/keystore/lease.key")
	issuer := getenvDefault("AUDIT_ISSUER", "https://locksmith.acme.example")
	now := parseNow(getenvDefault("AUDIT_NOW", "0"))

	keys := loadJWKS(jwksPath)
	leaseKey, _ := os.ReadFile(leaseKeyPath)
	leases := loadLeases(leasesPath)

	results := make([]tokResult, 0)
	for _, name := range listTokens(tokensDir) {
		raw, err := os.ReadFile(filepath.Join(tokensDir, name))
		var (
			t  compactToken
			ok bool
		)
		if err == nil {
			t, ok = parseToken(string(raw))
		}
		res := classify(t, err == nil && ok, keys, issuer, now, leaseKey, leases)
		res.ID = name
		results = append(results, res)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].ID < results[j].ID })

	activeJti := map[string]bool{}
	for _, r := range results {
		if r.Status == "active" {
			activeJti[r.Jti] = true
		}
	}
	orphanSet := map[string]bool{}
	for _, l := range leases {
		if leaseAuthentic(leaseKey, l) && !activeJti[l.jti] {
			orphanSet[l.jti] = true
		}
	}
	orphans := make([]string, 0, len(orphanSet))
	for j := range orphanSet {
		orphans = append(orphans, j)
	}
	sort.Strings(orphans)

	summary := map[string]int{}
	for _, r := range results {
		summary[r.Status]++
	}

	allActive := len(orphans) == 0
	for _, r := range results {
		if r.Status != "active" {
			allActive = false
		}
	}

	emit(report{
		Issuer:  issuer,
		Now:     now,
		Ok:      allActive,
		Orphans: orphans,
		Summary: summary,
		Tokens:  results,
	})
}
EOF_main

# Rebuild so /app/bin/jwtaudit reflects the repaired sources.
make -C "${APP_DIR:-/app}"
