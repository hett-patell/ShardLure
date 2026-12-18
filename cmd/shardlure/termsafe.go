package main

import (
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/networkshard/shardlure/internal/terminal"
)

// Keep CLI call sites on the same field escaping policy as the TUI.
func termSafe(s string) string { return terminal.Text(s) }

// jsonTermSafe re-escapes, as \uXXXX, the runes encoding/json leaves raw but a
// terminal may act on: DEL, the C1 controls (U+009B is an 8-bit CSI), the
// line/paragraph separators and every format character. The input must be
// encoding/json output: every non-ASCII rune then sits inside a string
// literal, so the result is still valid JSON and decodes to the same data.
// Escaping after marshalling, rather than sanitising fields before, keeps the
// output lossless for machine consumers.
func jsonTermSafe(js string) string {
	var b strings.Builder
	for _, r := range js {
		if r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			if r > 0xffff {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// fatalRemote is fatal for an error that can carry a remote service's
// response body or attacker-chosen text (the share/report runs): the message
// goes through termSafe before it reaches the operator's terminal.
func fatalRemote(err error) {
	fmt.Fprintf(os.Stderr, "error: %s\n", termSafe(err.Error()))
	os.Exit(1)
}
