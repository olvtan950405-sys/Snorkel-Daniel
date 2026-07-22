// FFprobe record parsing and validation.
//
// Each relayed segment has an FFprobe summary under PROBES_DIR. This loads that record
// and decides whether it is a valid MPEG-TS relay probe. The streams are returned in
// file order; canonicalization is responsible for ordering them (see canon.go).
//
// See /app/docs/attest-contract.md for the full validity rules.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type streamRec struct {
	index    int64
	codecTyp string
	codecNm  string
	packets  int64
	bytes    int64
}

type probe struct {
	segment  string
	durMicro int64
	size     int64
	streams  []streamRec
}

func pStr(m map[string]json.RawMessage, k string) (string, bool) {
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

// asInt accepts a JSON integer only (not a string, boolean, or fractional number).
func asInt(rm json.RawMessage) (int64, bool) {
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

func pInt(m map[string]json.RawMessage, k string) (int64, bool) {
	rm, ok := m[k]
	if !ok {
		return 0, false
	}
	return asInt(rm)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSize(rm json.RawMessage) (int64, bool) {
	if v, ok := asInt(rm); ok {
		if v >= 0 {
			return v, true
		}
		return 0, false
	}
	var s string
	if json.Unmarshal(rm, &s) == nil && allDigits(s) {
		n, err := strconv.ParseInt(s, 10, 64)
		if err == nil {
			return n, true
		}
	}
	return 0, false
}

// durationMicros validates the six-digit FFprobe duration string and returns the exact
// total microseconds.
func durationMicros(s string) (int64, bool) {
	dot := strings.IndexByte(s, '.')
	if dot <= 0 || dot != len(s)-7 {
		return 0, false
	}
	intPart, frac := s[:dot], s[dot+1:]
	if !allDigits(intPart) || len(frac) != 6 || !allDigits(frac) {
		return 0, false
	}
	sec, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return 0, false
	}
	us, err := strconv.ParseInt(frac, 10, 64)
	if err != nil {
		return 0, false
	}
	return sec*1_000_000 + us, true
}

func isPermutation(streams []streamRec) bool {
	n := len(streams)
	seen := make([]bool, n)
	for _, s := range streams {
		if s.index < 0 || s.index >= int64(n) || seen[s.index] {
			return false
		}
		seen[s.index] = true
	}
	return true
}

func loadProbe(dir, segment string) (probe, bool) {
	var pr probe
	pr.segment = segment

	data, err := os.ReadFile(filepath.Join(dir, segment+".json"))
	if err != nil {
		return pr, false
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return pr, false
	}

	if seg, ok := pStr(top, "segment"); !ok || seg != segment {
		return pr, false
	}

	frm, ok := top["format"]
	if !ok {
		return pr, false
	}
	var fmtObj map[string]json.RawMessage
	if json.Unmarshal(frm, &fmtObj) != nil {
		return pr, false
	}
	if name, ok := pStr(fmtObj, "format_name"); !ok || name != "mpegts" {
		return pr, false
	}
	dur, ok := pStr(fmtObj, "duration")
	if !ok {
		return pr, false
	}
	micros, ok := durationMicros(dur)
	if !ok {
		return pr, false
	}
	pr.durMicro = micros

	szRaw, present := fmtObj["size"]
	if !present {
		return pr, false
	}
	size, ok := parseSize(szRaw)
	if !ok {
		return pr, false
	}
	pr.size = size

	if _, present := fmtObj["nb_streams"]; !present {
		return pr, false
	}
	if _, ok := pInt(fmtObj, "nb_streams"); !ok {
		return pr, false
	}

	streamsRaw, present := top["streams"]
	if !present {
		return pr, false
	}
	var arr []json.RawMessage
	if json.Unmarshal(streamsRaw, &arr) != nil || len(arr) == 0 {
		return pr, false
	}
	var streams []streamRec
	for _, sraw := range arr {
		var sm map[string]json.RawMessage
		if json.Unmarshal(sraw, &sm) != nil {
			return pr, false
		}
		idx, ok := pInt(sm, "index")
		if !ok {
			return pr, false
		}
		ct, ok := pStr(sm, "codec_type")
		if !ok || (ct != "video" && ct != "audio") {
			return pr, false
		}
		cn, ok := pStr(sm, "codec_name")
		if !ok || cn == "" {
			return pr, false
		}
		pk, ok := pInt(sm, "packets")
		if !ok || pk < 0 {
			return pr, false
		}
		by, ok := pInt(sm, "bytes")
		if !ok || by < 0 {
			return pr, false
		}
		streams = append(streams, streamRec{index: idx, codecTyp: ct, codecNm: cn, packets: pk, bytes: by})
	}
	if !isPermutation(streams) {
		return pr, false
	}

	pr.streams = streams
	return pr, true
}
