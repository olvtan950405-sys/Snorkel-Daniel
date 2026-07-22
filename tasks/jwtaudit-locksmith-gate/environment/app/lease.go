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

// loadLeases parses the lease store, skipping blank lines, comments, and any line
// that is not a well-formed five-field lease record.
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

// leaseMessage is the byte string the lease seal covers.
func leaseMessage(jti, subject string, notAfter int64) []byte {
	return []byte("lease\t" + jti + "\t" + subject + "\t" + strconv.FormatInt(notAfter, 10) + "\n")
}

// leaseAuthentic reports whether a record's MAC matches the lease key.
func leaseAuthentic(key []byte, r leaseRec) bool {
	want, ok := decodeSegment(r.mac)
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(leaseMessage(r.jti, r.subject, r.notAfter))
	return string(mac.Sum(nil)) == string(want)
}
