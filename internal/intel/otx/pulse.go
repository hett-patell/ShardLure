// Package otx builds historical threat-intelligence pulses for manual review and publication.
package otx

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/networkshard/shardlure/internal/intel/intelutil"
)

const (
	urlType = "URL"
	shaType = "FileHash-SHA256"

	maxURLBytes             = 256
	maxPathBytes            = 128
	maxPulseDescription     = 1024
	maxIndicatorDescription = 512

	maxEvidence = 32
)

var errTooMuchEvidence = errors.New("this campaign has too many capture pairs for one OTX Pulse")

// Evidence contains only the public URL and verified payload metadata. The
// caller is responsible for proving the capture and corroborating the payload.
type Evidence struct {
	URL, SHA256, FileKind string
	CapturedAt            time.Time
}

// Pulse is the exact payload presented for review and sent to OTX.
type Pulse struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Public      bool        `json:"public"`
	TLP         string      `json:"TLP"`
	Tags        []string    `json:"tags"`
	Indicators  []Indicator `json:"indicators"`
}

// Draft is the operator-written part of the Pulse. Evidence and publication
// policy come from the server-built Pulse, not the request.
type Draft struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

func validPulseTitle(name string) bool {
	// Find embeds the title in an OTX quoted search expression.
	return validDraftText(name, 64, false) && !strings.ContainsAny(name, `"\\`)
}

func validDraftText(s string, maxBytes int, multiline bool) bool {
	if s == "" || len(s) > maxBytes || strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\uFFFD') && !(multiline && (r == '\n' || r == '\t')) {
			return false
		}
	}
	return true
}

// Apply validates and replaces only the human-written fields. Normalization
// belongs before review: a submitted draft must match the reviewed payload.
func (d Draft) Apply(p Pulse) (Pulse, error) {
	if !validPulseTitle(d.Name) {
		return Pulse{}, errors.New("Enter a title of 1–64 UTF-8 bytes without double quotes, backslashes or control characters")
	}
	if !validDraftText(d.Description, maxPulseDescription, true) {
		return Pulse{}, errors.New("Enter a description of 1–1024 UTF-8 bytes; line breaks and tabs are allowed")
	}
	if len(d.Tags) > 12 {
		return Pulse{}, errors.New("Enter no more than 12 tags")
	}
	for i, tag := range d.Tags {
		if !validDraftText(tag, 40, false) || strings.ContainsRune(tag, ',') {
			return Pulse{}, errors.New("Each tag must be 1–40 UTF-8 bytes and cannot contain a comma")
		}
		for _, previous := range d.Tags[:i] {
			if strings.EqualFold(tag, previous) {
				return Pulse{}, errors.New("Use each tag only once")
			}
		}
	}
	p.Name, p.Description, p.Tags = d.Name, d.Description, d.Tags
	if p.Tags == nil {
		p.Tags = []string{}
	}
	return p, nil
}

// Indicator is the exact OTX indicator and its accompanying review text.
type Indicator struct {
	Type        string `json:"type"`
	Indicator   string `json:"indicator"`
	Title       string `json:"title"`
	Description string `json:"description"`
	IsActive    *bool  `json:"is_active,omitempty"`
}

type observation struct {
	url, sha, kind string
	at             time.Time
}

// Build validates the entire selection, then produces a byte-stable pulse. It
// retains the earliest capture time (UTC, to seconds) for each exact URL/hash pair.
func Build(evidence []Evidence) (Pulse, error) {
	if len(evidence) == 0 {
		return Pulse{}, errors.New("select at least one observation for the OTX pulse")
	}
	if len(evidence) > maxEvidence {
		return Pulse{}, errTooMuchEvidence
	}

	rows := make([]observation, len(evidence))
	for i, e := range evidence {
		if err := VetURL(e.URL); err != nil {
			return Pulse{}, fmt.Errorf("observation %d: %w", i+1, err)
		}
		if len(e.SHA256) != 64 || !lowerHex(e.SHA256) {
			return Pulse{}, fmt.Errorf("observation %d: expected a lowercase SHA-256 hash", i+1)
		}
		if !knownFileKind(e.FileKind) {
			return Pulse{}, fmt.Errorf("observation %d: unrecognized payload file kind", i+1)
		}
		at := e.CapturedAt.UTC()
		if at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
			return Pulse{}, fmt.Errorf("observation %d: missing or invalid capture date", i+1)
		}
		rows[i] = observation{e.URL, e.SHA256, e.FileKind, at}
	}

	slices.SortFunc(rows, func(a, b observation) int {
		return cmp.Or(cmp.Compare(a.url, b.url), cmp.Compare(a.sha, b.sha), a.at.Compare(b.at), cmp.Compare(a.kind, b.kind))
	})
	rows = slices.CompactFunc(rows, func(a, b observation) bool { return a.url == b.url && a.sha == b.sha })

	urls := make(map[string]string)
	hashes := make(map[string]observation)
	digest := sha256.New()
	earliest, latest := rows[0].at, rows[0].at
	for _, row := range rows {
		if row.at.Before(earliest) {
			earliest = row.at
		}
		if row.at.After(latest) {
			latest = row.at
		}
		timestamp := row.at.Format(time.RFC3339)
		fmt.Fprintf(digest, "%s\x00%s\x00%s\x00%s\n", row.url, row.sha, timestamp, row.kind)
		if !appendNote(urls, row.url, timestamp, row.sha, row.kind) {
			return Pulse{}, errTooMuchEvidence
		}
		if r, ok := hashes[row.sha]; !ok || row.at.Before(r.at) {
			hashes[row.sha] = row
		}
	}

	indicators := make([]Indicator, 0, len(urls)+len(hashes))
	for _, value := range sortedKeys(urls) {
		inactive := false
		indicators = append(indicators, Indicator{urlType, value, "Historical payload URL", urls[value], &inactive})
	}
	for _, value := range sortedKeys(hashes) {
		row := hashes[value]
		note := fmt.Sprintf("%s; earliest verified capture %s.", row.kind, row.at.Format(time.RFC3339))
		indicators = append(indicators, Indicator{shaType, value, "Observed payload SHA-256", note, nil})
	}
	window := earliest.Format(time.RFC3339)
	if end := latest.Format(time.RFC3339); end != window {
		window += " to " + end
	}
	description := fmt.Sprintf("ShardLure matched SSH honeypot downloads to independent archive captures. "+
		"Distinct URL-to-file matches: %d. Capture time (UTC): %s. See the URL notes for timestamps and SHA-256. "+
		"Use these historical indicators to search existing logs. Current availability, successful infection, command-and-control, malware family, and operator identity are not asserted.",
		len(rows), window)
	if len(description) > maxPulseDescription {
		return Pulse{}, errTooMuchEvidence
	}
	return Pulse{
		Name:        fmt.Sprintf("Historical payloads %s %x", earliest.Format(time.DateOnly), digest.Sum(nil)[:12]),
		Description: description,
		Public:      true,
		TLP:         "white",
		Tags:        []string{"shardlure", "honeypot", "ssh", "historical", "payload-delivery"},
		Indicators:  indicators,
	}, nil
}

func appendNote(notes map[string]string, key, date, counterpart, kind string) bool {
	prefix, exists := notes[key]
	if !exists {
		prefix = "Historical observations (UTC):"
	}
	if len(prefix)+len(date)+len(counterpart)+len(kind)+6 > maxIndicatorDescription {
		return false
	}
	notes[key] = prefix + "\n" + date + ": " + counterpart + " (" + kind + ")"
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func knownFileKind(kind string) bool {
	switch kind {
	case "ELF", "PE executable", "Script", "Shell script", "Shell script (scp-framed)",
		"Python script", "Python (no shebang)", "Perl script", "Ruby script":
		return true
	}
	return false
}

func lowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// VetURL refuses ambiguous, non-public, or credential-bearing URLs without
// normalizing a potentially different fetch target into a new indicator.
func VetURL(raw string) error {
	if len(raw) > maxURLBytes {
		return errors.New("URL is too long for an OTX indicator")
	}
	if strings.ContainsAny(raw, "?#%") {
		return errors.New("URL contains a query, fragment, or escape")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || !strings.HasPrefix(raw, u.Scheme+"://") || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("expected a canonical HTTP or HTTPS URL")
	}
	if u.User != nil {
		return errors.New("URL contains credentials")
	}

	host := u.Hostname()
	if host != intelutil.HostNormalise(host) {
		return errors.New("URL hostname is not canonical")
	}
	kind, reason := intelutil.PublicHostKind(host)
	if kind == "" {
		return errors.New(reason)
	}
	authority := host
	if kind == "ip" {
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Unmap().String() != host {
			return errors.New("URL IP address is not canonical")
		}
		if ip.Is6() {
			authority = "[" + host + "]"
		}
	} else {
		if !validDomain(host) {
			return errors.New("URL hostname is not a canonical public domain")
		}
		if noisyHost(host) {
			return errors.New("URL hostname is a shared service, package host, or redirector")
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
			u.Scheme == "http" && n == 80 || u.Scheme == "https" && n == 443 {
			return errors.New("URL port is invalid or not canonical")
		}
		authority += ":" + port
	}
	if u.Host != authority {
		return errors.New("URL authority is not canonical")
	}

	p := u.Path
	if len(p) == 0 || len(p) > maxPathBytes || p[0] != '/' || path.Clean(p) != strings.TrimSuffix(p, "/") && p != "/" {
		return errors.New("URL must have a short canonical path")
	}
	for i := range len(p) {
		c := p[i]
		if !asciiLetter(c) && (c < '0' || c > '9') && !strings.ContainsRune("/-._~", rune(c)) {
			return errors.New("URL path contains unsupported characters")
		}
	}
	return nil
}

func asciiLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func validDomain(host string) bool {
	// A final numeric label can make clients interpret a DNS-looking name
	// as an IPv4 address. Treat it as ambiguous rather than trying to resolve it.
	if intelutil.IsNumericHost(host[strings.LastIndexByte(host, '.')+1:]) {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !asciiLetter(c) && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func noisyHost(host string) bool {
	// Known noisy shared services and legitimate package sources; the match
	// includes subdomains but never lookalike suffixes such as notgithub.com.
	for _, domain := range [...]string{
		"apache.org", "archive.org", "bitbucket.org", "busybox.net", "debian.org",
		"discordapp.com", "docker.com", "docs.google.com", "drive.google.com",
		"dropbox.com", "dropboxusercontent.com", "github.com", "github.io",
		"githubusercontent.com", "gitlab.com", "gitlab.io", "gitee.com", "googleusercontent.com",
		"npmjs.org", "pastebin.com", "pythonhosted.org", "sourceforge.net", "ubuntu.com",
	} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}
