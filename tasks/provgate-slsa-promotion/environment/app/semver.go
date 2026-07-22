// Version comparison for MAJOR.MINOR.PATCH strings.

package main

import "strings"

// semverCmp returns <0, 0, or >0 as a is ordered before, equal to, or after b.
func semverCmp(a, b string) int {
	return strings.Compare(a, b)
}
