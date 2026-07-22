// Computes artifact digests by driving the system sha256sum, so the digests the
// gate records match exactly what the release audits (`sha256sum -c`) produce.

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// sha256File returns the lower-case hex SHA-256 of the file at path.
func sha256File(path string) (string, error) {
	out, err := exec.Command("sh", "-c", "sha256sum "+path+" 2>/dev/null").Output()
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return "", fmt.Errorf("sha256sum: no output for %q", path)
	}
	return fields[0], nil
}
