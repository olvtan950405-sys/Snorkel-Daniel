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

// listTokens returns the sorted base names of the *.jwt files in dir.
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
<<<<<<< HEAD
	if t.exp <= now {
		r.Status = "expired"
		return r
	}
	if !verifySignature(key, t.alg, signingInput(t), t.sigSeg) {
		r.Status = "bad_signature"
		return r
	}
=======
	if !verifySignature(key, t.alg, signingInput(t), t.sigSeg) {
		r.Status = "bad_signature"
		return r
	}
	if t.exp <= now || (t.hasNbf && t.nbf > now) {
		r.Status = "expired"
		return r
	}
>>>>>>> feature/audit-pipeline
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
