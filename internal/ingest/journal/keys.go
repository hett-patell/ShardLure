package journal

import (
	"encoding/base64"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// AcceptedPublicKey is the exact public-key identity carried by a complete
// authenticated sshd accepted-publickey record. It deliberately does not
// retain the raw line: the fingerprint, user and source address are the only
// fields the research view needs.
type AcceptedPublicKey struct {
	Fingerprint string
	User        string
	IP          string
}

// reAcceptedPublicKeyLine is anchored at both ends on purpose. The generic
// parser accepts any line whose prefix looks like an accepted publickey
// record; this helper is only for evidence that the host itself authenticated
// a key, so a decoy command quoting an sshd line, a truncated record, a
// record with an MD5 fingerprint, or an accepted line with trailing text is
// not an observation.
//
// The separator is [ \t] rather than \s so an embedded newline cannot make
// two unrelated lines look like one authenticated record.
var reAcceptedPublicKeyLine = regexp.MustCompile(`^\S+[ \t]+\S+[ \t]+` + sshdRecord + `\[\d+\]:[ \t]+Accepted publickey for (\S+)[ \t]+from (\S+)[ \t]+port ([0-9]{1,5})[ \t]+ssh2:[ \t]+\S+[ \t]+(SHA256:[A-Za-z0-9+/]{43})$`)

var sha256Fingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// ParseAcceptedPublicKey extracts the exact SHA256 fingerprint from a full,
// authenticated sshd accepted-publickey line. It returns false for an
// incomplete or altered record, leaving the key state unknown rather than
// guessing.
func ParseAcceptedPublicKey(line string) (AcceptedPublicKey, bool) {
	line = strings.TrimSpace(sanitiseText(line))
	if line == "" {
		return AcceptedPublicKey{}, false
	}
	m := reAcceptedPublicKeyLine.FindStringSubmatch(line)
	if len(m) == 0 {
		return AcceptedPublicKey{}, false
	}
	user, ip, fp := m[1], m[2], m[4]
	port, err := strconv.Atoi(m[3])
	if err != nil || port < 1 || port > 65535 || user == "" || net.ParseIP(ip) == nil {
		return AcceptedPublicKey{}, false
	}
	if !ValidSHA256Fingerprint(fp) {
		return AcceptedPublicKey{}, false
	}
	return AcceptedPublicKey{Fingerprint: fp, User: user, IP: ip}, true
}

// ValidSHA256Fingerprint reports whether fp is an OpenSSH SHA256 fingerprint:
// the literal prefix followed by the strict, unpadded base64 encoding of a
// 32-byte digest. It is the only fingerprint form this audit compares, so an
// MD5 fingerprint is shown as unknown rather than matched byte-for-byte with
// a different spelling.
func ValidSHA256Fingerprint(fp string) bool {
	if !sha256Fingerprint.MatchString(fp) {
		return false
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(fp[len("SHA256:"):])
	return err == nil && len(raw) == sha256Size
}

const sha256Size = 32
