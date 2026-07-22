// Endpoint classification.

package main

import "strings"

// classify returns the kind of a captured request from its URL path: one of
// "artifact", "tag", "generic", or "unknown". See the contract for the rules.
func classify(path string) string {
	p := path
	if strings.HasPrefix(p, "/api/2.0/mlflow-artifacts/") {
		return "artifact"
	}
	if p == "/api/2.0/mlflow/runs/set-tag" || p == "/api/2.0/mlflow/runs/log-batch" {
		return "tag"
	}
	if strings.HasPrefix(p, "/api/2.0/mlflow/") {
		return "generic"
	}
	return "unknown"
}
