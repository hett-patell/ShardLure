// Package shelltext identifies shell input suitable for text summaries.
package shelltext

import "unicode"

// IsText rejects control bytes and replacement characters, which can be
// introduced when the sensor decodes binary input. Keep normal shell whitespace.
func IsText(cmd string) bool {
	for _, r := range cmd {
		if r == unicode.ReplacementChar || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return false
		}
	}
	return true
}
