// base64url helpers. Key-ring public keys and per-edge signatures are unpadded
// base64url; a single decoder keeps that consistent everywhere.

package main

import "encoding/base64"

// decodeB64url decodes one unpadded base64url string. ok is false when the input is
// not valid unpadded base64url.
func decodeB64url(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}
