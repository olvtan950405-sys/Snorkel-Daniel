// GraphML topology parsing.
//
// The relay topology is a GraphML document. Only the edge-key declarations, the node
// ids, and the edges (with their segment/signer data) are consulted. An edge without
// an id is ignored; an edge with an id but a malformed structure is reported as
// broken_edge (see /app/docs/attest-contract.md).

package main

import (
	"encoding/xml"
	"os"
	"strings"
)

type edge struct {
	id      string
	source  string
	target  string
	segment string
	signer  string
	broken  bool
}

type gmlData struct {
	Key   string `xml:"key,attr"`
	Value string `xml:",chardata"`
}

type gmlEdge struct {
	ID     string    `xml:"id,attr"`
	Source string    `xml:"source,attr"`
	Target string    `xml:"target,attr"`
	Data   []gmlData `xml:"data"`
}

type gmlNode struct {
	ID string `xml:"id,attr"`
}

type gmlKey struct {
	ID       string `xml:"id,attr"`
	For      string `xml:"for,attr"`
	AttrName string `xml:"attr.name,attr"`
}

type gmlGraph struct {
	Nodes []gmlNode `xml:"node"`
	Edges []gmlEdge `xml:"edge"`
}

type gmlDoc struct {
	Keys  []gmlKey `xml:"key"`
	Graph gmlGraph `xml:"graph"`
}

// loadTopology parses the GraphML document and returns the edges that carry an id, in
// document order, with first-id-wins de-duplication applied and each edge's broken
// flag set. On any read or parse failure it returns no edges.
func loadTopology(path string) []edge {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc gmlDoc
	if xml.Unmarshal(data, &doc) != nil {
		return nil
	}

	keyName := map[string]string{}
	for _, k := range doc.Keys {
		keyName[k.ID] = k.AttrName
	}
	nodes := map[string]bool{}
	for _, n := range doc.Graph.Nodes {
		if n.ID != "" {
			nodes[n.ID] = true
		}
	}

	var out []edge
	seen := map[string]bool{}
	for _, e := range doc.Graph.Edges {
		if e.ID == "" || seen[e.ID] {
			continue
		}
		seen[e.ID] = true

		attrs := map[string][]string{}
		for _, d := range e.Data {
			name := keyName[d.Key]
			if name == "" {
				continue
			}
			attrs[name] = append(attrs[name], strings.TrimSpace(d.Value))
		}
		first := func(name string) string {
			if v := attrs[name]; len(v) > 0 {
				return v[0]
			}
			return ""
		}
		seg := first("segment")
		signer := first("signer")

		ed := edge{id: e.ID, source: e.Source, target: e.Target, segment: seg, signer: signer}
		ed.broken = e.Source == "" || e.Target == "" ||
			!nodes[e.Source] || !nodes[e.Target] ||
			len(attrs["segment"]) != 1 || len(attrs["signer"]) != 1 ||
			seg == "" || signer == ""
		out = append(out, ed)
	}
	return out
}
