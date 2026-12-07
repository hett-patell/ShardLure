package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestListOTXEvidenceRequiresExactCowrieAndQuarantinePair(t *testing.T) {
	st := newTestStore(t, "otx-evidence.db")
	ctx := context.Background()
	at := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	const actor, memberID = "cowrie:member", "c-member"
	const root, download = "https://example.test/", "cowrie.session.file_download"
	shaA, shaB, shaOther := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)

	event := func(session, actorID, kind, eventID, rawURL, cmd, sha string, seen time.Time) {
		t.Helper()
		raw, err := json.Marshal(map[string]string{"eventid": eventID, "url": rawURL, "shasum": sha})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.InsertEvent(&models.Event{TS: seen, Source: models.SourceCowrie, Kind: models.EventKind(kind),
			SrcIP: "192.0.2.1", SessionID: session, ActorID: actorID, Command: cmd, SHA256: sha, Raw: string(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	capture := func(name, sha, origin, status, captured, path string, depth, epoch int) {
		t.Helper()
		if _, err := st.db.Exec(`INSERT INTO artifacts
(ts,url,local_path,sha256,size_bytes,origin,status,created_at,last_successful_fetch_at,depth,fetch_epoch)
VALUES(?,?,?,?,32,?,?,?,?,?,?)`, captureTime(at), root+name, path, sha, origin, status, captureTime(at), captured, depth, epoch); err != nil {
			t.Fatal(err)
		}
	}

	event("s1", actor, "file_download", download, root+"payload", root+"not-the-raw-url", shaA, at)
	event("s1", actor, "file_download", download, root+"payload", "", shaA, at.Add(time.Second))
	event("s2", actor, "file_download", download, root+"payload", "", strings.ToUpper(shaB), at)
	event("s3", "cowrie:outsider", "file_download", download, root+"outsider", "", shaA, at)
	event("s1", actor, "file_download", download+".failed", root+"failed", "", shaA, at)
	event("s1", actor, "file_download", download, root+"wrong-hash", "", shaA, at)
	event("s1", actor, "file_download", download, root+"wrong-reason", "", shaOther, at)
	event("s1", actor, "file_download", download, root+"harvested", "", shaA, at)
	event("s1", actor, "file_download", download, root+"cowrie-only", "", shaA, at)
	event("s-old", actor, "file_download", download, root+"older-than-grouping", "", shaA, at.Add(-time.Hour))
	if _, err := st.RecordCampaignEvidence(ctx, 1000); err != nil {
		t.Fatal(err)
	}
	// The event exists but was not recorded into this payload occurrence yet.
	event("s1", actor, "file_download", download, root+"later-unrecorded", "", shaA, at.Add(2*time.Second))
	// A direct session-key join cannot borrow the payload occurrence from s1.
	event("s-unrecorded", actor, "file_download", download, root+"other-session", "", shaA, at)

	const quarantine = "quarantine_fetch"
	// The zero-fraction legacy spelling sorts after any fractional spelling
	// as raw text. Even two times in the same millisecond must stay ordered.
	first := at.Format(time.RFC3339)
	capture("payload", shaA, quarantine, "fetched", captureTime(at.Add(100*time.Nanosecond)), "quarantine/later", 0, 0)
	capture("payload", shaA, quarantine, "fetched", first, "quarantine/earliest", 0, 1)
	capture("payload", shaB, quarantine, "fetched", captureTime(at.Add(time.Hour)), "quarantine/variant", 0, 2)
	capture("wrong-hash", shaB, quarantine, "fetched", first, "quarantine/wrong-hash", 0, 0)
	capture("wrong-reason", shaOther, quarantine, "fetched", first, "quarantine/wrong-reason", 0, 0)
	capture("harvested", shaA, quarantine, "fetched", first, "quarantine/harvested", 1, 0)
	capture("cowrie-only", shaA, "cowrie_file_download", "fetched", first, "cowrie/local", 0, 0)
	for _, name := range []string{"failed", "outsider", "not-the-raw-url", "older-than-grouping", "later-unrecorded", "other-session"} {
		capture(name, shaA, quarantine, "fetched", first, "quarantine/"+name, 0, 0)
	}
	if err := st.SaveGrouping(ctx, []CampaignRow{{ID: memberID, FirstSeen: at, LastSeen: at.Add(time.Minute),
		Members: []CampaignMemberRow{{ActorID: actor, Sessions: 2, Reasons: `[{"kind":"payload","value":"` + shaA + `"},{"Kind":"payload","Value":"` + shaB + `"}]`}},
	}}, nil, nil, 0); err != nil {
		t.Fatal(err)
	}

	want := []OTXEvidence{
		{URL: root + "payload", SHA256: shaA, Path: "quarantine/earliest", CapturedAt: first, Size: 32},
		{URL: root + "payload", SHA256: shaB, Path: "quarantine/variant", CapturedAt: captureTime(at.Add(time.Hour)), Size: 32},
	}
	for _, limit := range []int{1, 2, 10} {
		got, err := st.ListOTXEvidence(ctx, memberID, limit)
		if err != nil || !reflect.DeepEqual(got, want[:min(limit, len(want))]) {
			t.Fatalf("limit %d: got %+v, %v; want %+v", limit, got, err, want[:min(limit, len(want))])
		}
	}
}

func TestOTXSubmissionLedgerSurvivesMigrationAndSnapshot(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "otx.db")
	old, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { old.Close() })
	if _, err := old.db.Exec(`DROP TABLE otx_submissions;
DROP INDEX idx_campaign_aliases_target;
DROP INDEX idx_campaign_payload_actor;
DELETE FROM schema_migrations WHERE version>27`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	first := OTXSubmission{CampaignID: "c-first", Title: "First evidence identity", PublicTitle: "Operator edited title", Digest: "review-a"}
	changed := OTXSubmission{CampaignID: first.CampaignID, Title: "Changed title", Digest: "review-b"}
	sameTitle := OTXSubmission{CampaignID: "c-other", Title: first.Title, Digest: "review-c"}
	if _, err := st.GetOTXSubmission(ctx, first.CampaignID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing reservation: %v", err)
	}
	if ok, err := st.ClaimOTXSubmission(ctx, first); err != nil || !ok {
		t.Fatalf("initial claim = %v, %v", ok, err)
	}
	for _, rec := range []OTXSubmission{changed, sameTitle} {
		if ok, err := st.ClaimOTXSubmission(ctx, rec); err != nil || ok {
			t.Fatalf("duplicate claim = %v, %v for %+v", ok, err, rec)
		}
		if got, err := st.FindOTXSubmission(ctx, rec.CampaignID, rec.Title); err != nil || got != first {
			t.Fatalf("find conflict: %+v, %v", got, err)
		}
	}
	for _, rec := range []OTXSubmission{
		{CampaignID: "c-new", Title: "Different evidence", PublicTitle: first.PublicTitle, Digest: "d"},
		{CampaignID: "c-new", Title: first.PublicTitle, Digest: "d"},
	} {
		if ok, err := st.ClaimOTXSubmission(ctx, rec); err != nil || ok {
			t.Fatalf("duplicate public title: %v, %v for %+v", ok, err, rec)
		}
	}

	dest := filepath.Join(t.TempDir(), "copy.db")
	info, err := SnapshotDatabase(ctx, path, dest)
	if err != nil || info.TableCounts["otx_submissions"] != 1 {
		t.Fatalf("snapshot did not carry the pending reservation: %+v, %v", info, err)
	}
	copy, err := Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	if got, err := copy.GetOTXSubmission(ctx, first.CampaignID); err != nil || got != first {
		t.Fatalf("snapshot reservation = %+v, %v", got, err)
	}
	if ok, err := copy.ClaimOTXSubmission(ctx, first); err != nil || ok {
		t.Fatalf("pending row after reopen did not block replay: %v, %v", ok, err)
	}

	const canonical = "c-current"
	if _, err := st.db.Exec(`INSERT INTO campaign_aliases(old_id,new_id,created_at) VALUES
(?,'c-transit',''),('c-transit',?,''),('c-stale',?,'')`, first.CampaignID, canonical, canonical); err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetOTXSubmission(ctx, canonical); err != nil || got != first {
		t.Fatalf("canonical lookup after merge = %+v, %v", got, err)
	}
	for _, id := range []string{canonical, "c-stale"} {
		if ok, err := st.ClaimOTXSubmission(ctx, OTXSubmission{CampaignID: id, Title: "Fresh title", Digest: "fresh"}); err != nil || ok {
			t.Fatalf("claim for %s after merge = %v, %v", id, ok, err)
		}
	}
	if ok, err := st.ClaimOTXSubmission(ctx, OTXSubmission{CampaignID: "c-no-ledger", Title: "Fresh title", Digest: "fresh"}); err != nil || !ok {
		t.Fatalf("unrelated claim = %v, %v", ok, err)
	}
	if _, err := st.db.Exec(`INSERT INTO campaign_aliases(old_id,new_id,created_at) VALUES('c-switch','c-unclaimed','')`); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.ClaimOTXSubmission(ctx, OTXSubmission{CampaignID: "c-switch", Title: "New title", Digest: "fresh"}); err != nil || ok {
		t.Fatalf("post-alias claim with no prior reservation = %v, %v", ok, err)
	}

	stale := first
	stale.Digest = "wrong digest"
	if err := st.ReleaseOTXSubmission(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if err := st.CompleteOTXSubmission(ctx, stale, "not-our-pulse"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale completion = %v", err)
	}
	if err := st.CompleteOTXSubmission(ctx, first, "our-pulse"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleaseOTXSubmission(ctx, first); err != nil {
		t.Fatal(err)
	}
	first.PulseID = "our-pulse"
	if got, err := st.GetOTXSubmission(ctx, canonical); err != nil || got != first {
		t.Fatalf("release changed a confirmed row: %+v, %v", got, err)
	}
	if err := copy.ReleaseOTXSubmission(ctx, OTXSubmission{CampaignID: first.CampaignID, Title: first.Title, Digest: first.Digest}); err != nil {
		t.Fatal(err)
	}
	if ok, err := copy.ClaimOTXSubmission(ctx, changed); err != nil || !ok {
		t.Fatalf("safe release did not permit a new claim: %v, %v", ok, err)
	}
}

func TestOTXDraftMigrationRetainsV28Reservations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "otx-v28.db")
	old, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.db.Exec(`DROP INDEX idx_otx_public_title;
ALTER TABLE otx_submissions DROP COLUMN public_title;
DROP TABLE research_sensor_evidence;
DELETE FROM schema_migrations WHERE version > 28;
INSERT INTO otx_submissions(campaign_id,title,digest,pulse_id)
VALUES ('c-pending','Original pending title','digest-1',''),
       ('c-done','Original published title','digest-2','confirmed');`); err != nil {
		old.Close()
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, want := range []OTXSubmission{
		{CampaignID: "c-pending", Title: "Original pending title", Digest: "digest-1"},
		{CampaignID: "c-done", Title: "Original published title", Digest: "digest-2", PulseID: "confirmed"},
	} {
		got, err := st.GetOTXSubmission(ctx, want.CampaignID)
		if err != nil || got != want || got.LookupTitle() != want.Title {
			t.Fatalf("v28 reservation after v29 migration = %+v, %v; want %+v", got, err, want)
		}
	}
}
