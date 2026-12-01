package journal

import (
	"fmt"
	"testing"

	"github.com/networkshard/shardlure/pkg/models"
)

const researchKeyFingerprint = "SHA256:a3pXoOM5a2tpPZaM56vV25nc+/JCaTsQNGnx6Na1k8I"

func TestResearchAcceptedPublicKeyRequiresCompleteRecord(t *testing.T) {
	for _, ident := range []string{"sshd", "sshd-session", "sshd-auth"} {
		message := "Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2: ED25519 " + researchKeyFingerprint
		record := fmt.Sprintf(`{"__CURSOR":"test","__REALTIME_TIMESTAMP":"1785146401000000","_HOSTNAME":"fixture","SYSLOG_IDENTIFIER":%q,"_PID":"17","MESSAGE":%q}`, ident, message)
		_, event, err := decodeJournalRecord([]byte(record), "journalctl:fixture")
		if err != nil || event == nil || event.Kind != models.KindAccepted {
			t.Fatalf("%s: decoded event %+v, err=%v", ident, event, err)
		}
		got, ok := ParseAcceptedPublicKey(event.Raw)
		if !ok || got.Fingerprint != researchKeyFingerprint || got.User != "deploy" || got.IP != "198.51.100.27" {
			t.Fatalf("%s: parsed %+v, ok=%v", ident, got, ok)
		}
	}
}

func TestResearchAcceptedPublicKeyRejectsUnrelatedOrIncompleteText(t *testing.T) {
	base := "2026-12-01T10:00:00+00:00 arm sshd[123]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2: ED25519 " + researchKeyFingerprint
	for _, line := range []string{
		// The generic parser's accepted prefix is not proof of a host login
		// when the record is truncated, carries no fingerprint, or is quoted
		// inside other text.
		"2026-12-01T10:00:00+00:00 arm sshd[123]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2",
		"2026-12-01T10:00:00+00:00 arm sshd[123]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2: ED25519",
		"echo '" + base + "'",
		base + " comment",
		"2026-12-01T10:00:00+00:00 arm sshd[123]: Accepted publickey for deploy from 198.51.100.27 port 0 ssh2: ED25519 " + researchKeyFingerprint,
		"2026-12-01T10:00:00+00:00 arm sshd[123]: Accepted publickey for deploy from not-an-ip port 52001 ssh2: ED25519 " + researchKeyFingerprint,
		"2026-12-01T10:00:00+00:00 arm sshd[123]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2: ED25519 SHA256:abc",
		"2026-12-01T10:00:00+00:00 arm sshd[123]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2: RSA MD5:aa:bb:cc",
	} {
		if got, ok := ParseAcceptedPublicKey(line); ok {
			t.Errorf("accepted %q as %+v", line, got)
		}
	}
}

func TestResearchSHA256FingerprintValidation(t *testing.T) {
	if !ValidSHA256Fingerprint(researchKeyFingerprint) {
		t.Fatal("known fingerprint rejected")
	}
	for _, fp := range []string{
		"",
		"SHA256:",
		"MD5:aa:bb",
		"SHA256:abc",
		"SHA256:" + researchKeyFingerprint[len("SHA256:"):43], // wrong length
		"SHA256:" + researchKeyFingerprint[len("SHA256:"):] + "=",
		"SHA256:" + "!" + researchKeyFingerprint[len("SHA256:")+1:],
	} {
		if ValidSHA256Fingerprint(fp) {
			t.Errorf("accepted %q", fp)
		}
	}
}
