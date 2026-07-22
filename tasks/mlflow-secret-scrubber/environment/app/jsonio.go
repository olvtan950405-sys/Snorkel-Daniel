// Capture parsing and canonical output.

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"strings"
)

// readCapture parses the JSON Lines capture at path into a slice of decoded
// request objects, in file order, skipping blank lines. Numbers are decoded as
// json.Number so integer sequence numbers round-trip exactly.
func readCapture(path string) ([]map[string]interface{}, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []map[string]interface{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var e map[string]interface{}
		if err := dec.Decode(&e); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// emit writes v to stdout as canonical JSON: sorted object keys, compact
// separators, no HTML escaping of <, >, or &, and exactly one trailing newline.
func emit(v interface{}) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := os.Stdout.Write(buf.Bytes())
	return err
}
