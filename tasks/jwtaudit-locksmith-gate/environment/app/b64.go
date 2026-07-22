// base64url helpers. JWS segments, JWK key material, and lease MACs are all
// unpadded base64url; a single decoder keeps that consistent everywhere.

package main

import "encoding/base64"

// decodeSegment decodes one unpadded base64url segment. ok is false when the input
// is not valid base64url.
func decodeSegment(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}
