package capture

import (
	"net"
	"regexp"
	"strings"
)

var (
	reHTTP = regexp.MustCompile(`(?i)https?://`)
	// reDevTCP catches bash's /dev/tcp/<host>/<port> reverse-shell form, which
	// reHTTP genuinely does not cover.
	reDevTCP = regexp.MustCompile(`(?i)/dev/tcp/([^/\s]+)/(\d+)`)
)

// Scan forward from the scheme, not to the end of the command and back:
// a long chain of adjacent pipelines must cost only one pass. A single &
// is ambiguous (query parameters); && and ; are operators unless the URL
// itself is quoted. A wrapper like sh -c "curl ...|sh" isn't a URL quote.
func urlEnd(command string, start int, quoted bool) int {
	parens := 0
	for i := start; i < len(command); i++ {
		switch command[i] {
		case ' ', '\t', '\r', '\n', '\v', '\f', '"', '\'', '<', '>', '`':
			return i
		case ';', '|':
			if !quoted {
				return i
			}
		case '&':
			if !quoted && strings.HasPrefix(command[i:], "&&") {
				return i
			}
		case '(':
			parens++
		case ')':
			if parens == 0 && !quoted {
				return i
			}
			parens--
		}
	}
	return len(command)
}

// trimURLTail removes trailing characters the token scanner swallowed
// but that cannot belong to the URL itself. Two classes:
//
//   - sentence/shell punctuation (. , : ! ?) — never the last character of a
//     URL an attacker actually means to fetch;
//   - a closing bracket with no opener INSIDE the token. `$(wget https://h/sh)`
//     is a command substitution, not a path, and the swallowed ')' produced a
//     second, permanently-unfetchable artifact row beside the real URL (seen on
//     prod: both `https://217.60.195.113/sh` and `.../sh)`).
//
// The bracket check is balance-aware rather than a blanket TrimRight because a
// URL may legitimately end in ')' — trimming that would corrupt the real target
// and lose the payload.
//
// The bracket counts are taken once and decremented as closers are trimmed,
// so the pass is linear: recounting per trailing byte made a 64 KiB line of
// ')' quadratic (~1.2 s per 1 MiB harvested script).
func trimURLTail(u string) string {
	open := [3]int{strings.Count(u, "("), strings.Count(u, "["), strings.Count(u, "{")}
	closed := [3]int{strings.Count(u, ")"), strings.Count(u, "]"), strings.Count(u, "}")}
	for len(u) > 0 {
		k := -1
		switch c := u[len(u)-1]; c {
		case '.', ',', ':', '!', '?':
		case ')':
			k = 0
		case ']':
			k = 1
		case '}':
			k = 2
		default:
			return u
		}
		if k >= 0 {
			if open[k] >= closed[k] {
				return u
			}
			closed[k]--
		}
		u = u[:len(u)-1]
	}
	return u
}

// ExtractURLs finds remote URLs and /dev/tcp targets in shell commands.
func ExtractURLs(command string) []string {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(u string) {
		// Reject anything the trim reduced to a bare scheme: "http://" has no
		// host for the fetcher to resolve, and recording it would put an
		// undialable row in the artifacts table.
		if i := strings.Index(u, "://"); i < 0 || len(u) <= i+3 {
			return
		}
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}

	// A closing backtick can delimit a URL inside a command substitution.
	// An opening backtick inside the path means the path is incomplete;
	// never enqueue the prefix as if it were the actual target.
	inBackticks := false
	for rest := command; rest != ""; {
		m := reHTTP.FindStringIndex(rest)
		if m == nil {
			break
		}
		if strings.Count(rest[:m[0]], "`")%2 != 0 {
			inBackticks = !inBackticks
		}
		quoted := m[0] > 0 && (rest[m[0]-1] == '"' || rest[m[0]-1] == '\'')
		end := urlEnd(rest, m[1], quoted)
		u := rest[m[0]:end]
		if !quoted {
			u = strings.TrimRight(u, "&")
		}
		if end == len(rest) || rest[end] != '`' || inBackticks {
			add(trimURLTail(u))
		}
		rest = rest[end:]
	}
	for _, m := range reDevTCP.FindAllStringSubmatch(command, -1) {
		if len(m) >= 3 {
			host, port := m[1], m[2]
			add("http://" + net.JoinHostPort(host, port) + "/")
		}
	}
	return out
}
