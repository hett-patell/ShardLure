package cowrie

import (
	"strings"
	"testing"

	"github.com/networkshard/shardlure/pkg/models"
)

const authFailedKeyFixture = `{"eventid":"cowrie.login.failed","timestamp":"2026-12-12T12:00:00Z","src_ip":"192.0.2.4","session":"test","username":"demo","fingerprint":"fixture-only","type":"ssh-ed25519"}`

func TestCowrieKeyFailureDoesNotClaimPasswordOrClientBanner(t *testing.T) {
	password := strings.Replace(authFailedKeyFixture, `"fingerprint":"fixture-only","type":"ssh-ed25519"`, `"password":"dummy"`, 1)
	success := strings.Replace(authFailedKeyFixture, "cowrie.login.failed", "cowrie.login.success", 1)
	for _, tc := range []struct {
		line string
		want models.EventKind
	}{{authFailedKeyFixture, models.KindFailedKey}, {password, models.KindFailedPass}, {success, models.KindAccepted}} {
		es, _, _, _, err := parseReader(strings.NewReader(tc.line+"\n"), false)
		if err != nil || len(es) != 1 || es[0].Kind != tc.want || es[0].SSHClient != "" {
			t.Fatalf("events=%+v err=%v; want %s, no client banner", es, err, tc.want)
		}
	}
	st := openTestStore(t)
	defer st.Close()
	path := writeTempCowrieLog(t, authFailedKeyFixture)
	// A pre-fix database stored this Cowrie key rejection as a failed password.
	es, _, _, _, err := parseReader(strings.NewReader(authFailedKeyFixture+"\n"), false)
	if err != nil || len(es) != 1 {
		t.Fatal("fixture")
	}
	es[0].Kind, es[0].SSHClient = models.KindFailedPass, "fixture-only"
	if err := st.InsertEvent(es[0]); err != nil {
		t.Fatal(err)
	}
	// Replay the historical event plus a separate, same-timestamp password:
	// reclassification must not duplicate the former or mask the latter.
	appendLine(t, path, password)
	res, err := IngestFileAppend(st, path, nil)
	if err != nil || res.Events != 1 {
		t.Fatalf("ingest = %+v, %v; want only newly observed password", res, err)
	}
	got, err := st.EventsBySource(models.SourceCowrie)
	if err != nil || len(got) != 2 {
		t.Fatalf("events=%d, err=%v", len(got), err)
	}
	seenPassword := false
	for _, e := range got {
		if e.Password == "dummy" && e.Kind == models.KindFailedPass {
			seenPassword = true
		}
	}
	if !seenPassword {
		t.Fatal("specific password observation was lost")
	}
}
