package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestResearchKeysBetweenFiltersWindowAndCaps(t *testing.T) {
	s := newTestStore(t, "research-keys.db")
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	until := since.Add(24 * time.Hour)

	insertMention := func(fp string, at time.Time) {
		t.Helper()
		stamp := formatFixedUTC(at)
		if _, err := s.db.Exec(`INSERT INTO campaign_evidence(kind,value,label,session_id,actor_id,src_ip,first_seen,last_seen)
VALUES('ssh_key',?,'label',?,'cowrie:a','203.0.113.9',?,?)`, fp, "s-"+fp, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	fps := []string{
		"SHA256:a3pXoOM5a2tpPZaM56vV25nc+/JCaTsQNGnx6Na1k8I",
		"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
	}
	insertMention(fps[0], since.Add(time.Hour))
	insertMention(fps[1], since.Add(2*time.Hour))
	insertMention("SHA256:"+strings.Repeat("A", 43), since.Add(-time.Hour)) // old
	insertMention("MALFORMED", since.Add(3*time.Hour))                      // not a SHA256-shaped value

	raw := "2026-12-01T05:00:00+00:00 arm sshd[1]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2: ED25519 " + fps[0]
	insertAccepted := func(at time.Time, raw string) {
		t.Helper()
		if err := s.InsertEvent(&models.Event{TS: at, Source: models.SourceJournal, Kind: models.KindAccepted,
			SrcIP: "198.51.100.27", Username: "deploy", Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	rawLater := strings.Replace(raw, "5:00:00", "6:00:00", 1)
	insertAccepted(since.Add(5*time.Hour), raw)
	insertAccepted(since.Add(6*time.Hour), rawLater)
	insertAccepted(since.Add(-time.Hour), strings.Replace(raw, "5:00:00", "23:00:00", 1)) // old
	// A Cowrie accepted event is the decoy, not this host's sshd.
	if err := s.InsertEvent(&models.Event{TS: since.Add(7 * time.Hour), Source: models.SourceCowrie, Kind: models.KindAccepted,
		SrcIP: "203.0.113.9", Username: "root", Raw: raw}); err != nil {
		t.Fatal(err)
	}

	got, err := s.ResearchKeysBetween(context.Background(), since, until, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !got.MentionsTruncated || len(got.Mentions) != 1 || got.Mentions[0].Fingerprint != fps[1] {
		t.Fatalf("mentions = %+v truncated=%v; want newest only and truncated", got.Mentions, got.MentionsTruncated)
	}
	if !got.AcceptedTruncated || len(got.Accepted) != 1 || got.Accepted[0].Raw != rawLater {
		t.Fatalf("accepted = %+v truncated=%v; want newest journal record only and truncated", got.Accepted, got.AcceptedTruncated)
	}

	all, err := s.ResearchKeysBetween(context.Background(), since, until, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Mentions) != 2 || len(all.Accepted) != 2 || all.MentionsTruncated || all.AcceptedTruncated {
		t.Fatalf("all = mentions %d accepted %d trunc %v/%v", len(all.Mentions), len(all.Accepted),
			all.MentionsTruncated, all.AcceptedTruncated)
	}
}

func TestResearchKeysBetweenEmptyStore(t *testing.T) {
	s := newTestStore(t, "research-keys-empty.db")
	got, err := s.ResearchKeysBetween(context.Background(), time.Now().Add(-24*time.Hour), time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mentions == nil || got.Accepted == nil || len(got.Mentions) != 0 || len(got.Accepted) != 0 ||
		got.MentionsTruncated || got.AcceptedTruncated {
		t.Fatalf("empty store = %+v", got)
	}
}
