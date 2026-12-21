package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestIntelYieldUTCDate(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 10, 0, 0, time.FixedZone("IST", 19800))
	for _, tc := range []struct{ input, want string }{{"", "2026-12-17"}, {"2026-12-17", "2026-12-17"}, {"2026-12-18", ""}, {"2026-2-8", ""}, {" 2026-12-17", ""}, {"2026-02-30", ""}, {"1970-01-07", ""}, {"1970-01-08", "1970-01-08"}} {
		got, err := IntelYieldEndDate(tc.input, now)
		if tc.want == "" {
			if err == nil {
				t.Errorf("accepted %q", tc.input)
			}
			continue
		}
		if err != nil || got.Location() != time.UTC || got.Format("2006-01-02T15:04:05") != tc.want+"T00:00:00" {
			t.Errorf("%q => %v %v", tc.input, got, err)
		}
	}
}

func yieldEvidenceFixture(t *testing.T, st *Store, ts time.Time, session, kind, raw, hash, state, reason string, sz int64) int64 {
	t.Helper()
	e := &models.Event{TS: ts, Source: models.SourceCowrie, Kind: models.EventKind(kind), SessionID: session, SrcIP: "192.0.2.1", SHA256: hash, Raw: raw}
	if err := st.InsertEvent(e); err != nil {
		t.Fatal(err)
	}
	if state == "" {
		return e.ID
	}
	gotHash, path := "", ""
	if state == "archived" {
		gotHash = hash
		path = "/private/synthetic"
	}
	_, err := st.db.Exec(`INSERT INTO capture_file_jobs(event_id,expected_sha256,state,result_path,result_sha256,result_size,next_attempt_at,reason,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, e.ID, hash, state, path, gotHash, sz, captureTime(ts), reason, captureTime(ts), captureTime(ts))
	if err != nil {
		t.Fatal(err)
	}
	if state == "archived" {
		yieldEvidenceArtifact(t, st, fmt.Sprintf("cowrie-event:%d", e.ID), hash, ts, sz, 0, "cowrie_file_download")
	}
	return e.ID
}

func yieldEvidenceArtifact(t *testing.T, st *Store, key, hash string, ts time.Time, sz, epoch int64, origin string) {
	t.Helper()
	if _, err := st.db.Exec(`INSERT INTO artifacts(ts,url,sha256,local_path,size_bytes,origin,status,created_at,fetch_epoch) VALUES(?,?,?,'/private/synthetic',?,?,'fetched',?,?)`, captureTime(ts), key, hash, sz, origin, captureTime(ts), epoch); err != nil {
		t.Fatal(err)
	}
}

func getYieldEvidence(t *testing.T, st *Store, start, end time.Time) IntelYieldEvidence {
	t.Helper()
	tx, err := st.db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	e, err := readIntelYieldEvidence(t.Context(), tx, start, end)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestIntelYieldEvidenceARMReference(t *testing.T) {
	st := newTestStore(t, "yield.db")
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 7)
	var hs []string
	for i := 0; i < 5; i++ {
		h := fmt.Sprintf("%064x", i+1)
		hs = append(hs, h)
		origin := "cowrie_file_download"
		if i == 0 {
			origin = "cowrie_download"
		}
		yieldEvidenceArtifact(t, st, fmt.Sprintf("earlier:%d", i), h, start.Add(-time.Second), 9, 0, origin)
	}
	// Same expected upload digest can occur in many sessions, not new payloads.
	for i := 0; i < 10; i++ {
		reason := ""
		if i < 2 {
			reason = "closed"
		}
		yieldEvidenceFixture(t, st, start.Add(time.Duration(i)*time.Second), fmt.Sprint("private-session-", i%6), "file_upload", fmt.Sprintf(`{"eventid":"cowrie.session.file_upload","sftp_close_reason":%q}`, reason), hs[i%5], "archived", "", 9)
	}
	yieldEvidenceFixture(t, st, start, "private-session-0", "file_upload", `{"eventid":"cowrie.session.file_upload","sftp_close_reason":"session_timeout"}`, hs[0], "rejected", "empty", 0)
	for i := 0; i < 197; i++ {
		yieldEvidenceFixture(t, st, end.Add(-time.Second-time.Duration(i)*time.Second), "private-session-writer", "file_download", funnelRedirectRaw, hs[i%5], "archived", "", 9)
	}
	yieldEvidenceFixture(t, st, end, "outside", "file_upload", "{}", hs[0], "archived", "", 9)
	e := getYieldEvidence(t, st, start, end)
	by := map[string]IntelYieldFileKind{}
	for _, row := range e.ByKind {
		by[row.Kind] = row
	}
	if len(by) != 6 || by["upload"].Events != 11 || by["upload"].MatchedReceipts != 10 || by["upload"].RejectedEmpty != 1 || by["redirect"].Events != 197 || by["redirect"].MatchedReceipts != 197 || by["download"].Events != 0 {
		t.Fatalf("groups: %+v", by)
	}
	if e.MatchedReceipts != 207 || e.DistinctRetainedHashes != 5 || e.FirstRetainedHashes != 0 || e.ArchivedUploadSessions != 6 || e.MatchedSFTPNormalClose != 2 || e.EmptyUploadTimeout != 1 {
		t.Fatalf("totals: %+v", e)
	}
	b, _ := json.Marshal(e)
	if strings.Contains(string(b), "private") || strings.Contains(string(b), hs[0]) {
		t.Fatal("private data escaped")
	}
}

func TestIntelYieldRejectsUnmatchedArchivesAndWrongEvidence(t *testing.T) {
	st := newTestStore(t, "yield-links.db")
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 7)
	h := strings.Repeat("a", 64)
	for i, q := range []string{
		"UPDATE events SET sha256=?1 WHERE id=?2",
		"UPDATE capture_file_jobs SET expected_sha256=?1 WHERE event_id=?2",
		"UPDATE capture_file_jobs SET result_size=4 WHERE event_id=?2",
		"UPDATE artifacts SET fetch_epoch=1 WHERE url='cowrie-event:'||?2",
		"UPDATE artifacts SET origin='quarantine_fetch' WHERE url='cowrie-event:'||?2",
		"UPDATE capture_file_jobs SET result_path='/private/mismatch' WHERE event_id=?2",
	} {
		id := yieldEvidenceFixture(t, st, start, fmt.Sprint(i), "file_upload", "{}", h, "archived", "", 3)
		if _, err := st.db.Exec(q, strings.Repeat("b", 64), id); err != nil {
			t.Fatal(err)
		}
	}
	id := yieldEvidenceFixture(t, st, start, "private", "file_upload", "{}", h, "archived", "", 3)
	yieldEvidenceArtifact(t, st, fmt.Sprintf("cowrie-event:%d", id), h, start, 3, 1, "cowrie_file_download")
	yieldEvidenceFixture(t, st, start, "pending", "file_upload", "{}", h, "retry", "", 0)
	yieldEvidenceFixture(t, st, start, "missing", "file_download", funnelNetworkRaw, h, "", "", 0)
	discovery := yieldEvidenceFixture(t, st, start, "reject", "file_download", "garbled", h, "", "", 0)
	if _, err := st.db.Exec(`INSERT INTO capture_discovery_errors VALUES(?,'file_download','invalid_metadata',?)`, discovery, captureTime(start)); err != nil {
		t.Fatal(err)
	}
	// A failed network fetch, stdin and unrelated journal data are not uploads or successful downloads.
	yieldEvidenceFixture(t, st, start, "unknown", "file_download", funnelFailedRaw, h, "failed", "read_failure", 0)
	yieldEvidenceFixture(t, st, start, "stdin", "file_download", funnelStdinRaw, h, "rejected", "too_large", 0)
	funnelEventFrom(t, st, start, models.SourceJournal, models.KindFileUp, "not-cowrie", "")
	e := getYieldEvidence(t, st, start, end)
	by := map[string]IntelYieldFileKind{}
	for _, k := range e.ByKind {
		by[k.Kind] = k
	}
	if by["upload"].Events != 8 || by["upload"].MatchedReceipts != 1 || by["upload"].UnmatchedArchived != 6 || by["upload"].Pending != 1 || e.DistinctRetainedHashes != 1 || by["download"].MissingJobs != 1 || by["unknown"].DiscoveryRejected != 1 || by["download_failed"].Failed != 1 || by["stdin"].RejectedOther != 1 {
		t.Fatalf("wrong receipts/categories: %+v", e)
	}
}

func TestIntelYieldFirstRetentionByArchiveClockAndSource(t *testing.T) {
	st := newTestStore(t, "yield-novelty.db")
	s := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	e := s.AddDate(0, 0, 7)
	h := strings.Repeat("a", 64)
	h2 := strings.Repeat("b", 64)
	h3 := strings.Repeat("c", 64)
	h4 := strings.Repeat("d", 64)
	yieldEvidenceArtifact(t, st, "quarantine", h, s.Add(-time.Hour), 8, 0, "quarantine_fetch")
	yieldEvidenceArtifact(t, st, "first-cowrie", h, s, 8, 0, "cowrie_file_download")
	yieldEvidenceArtifact(t, st, "repeated", h, s.Add(time.Hour), 8, 0, "cowrie_download")
	yieldEvidenceArtifact(t, st, "old", h2, s, 9, 0, "cowrie_download")
	if _, err := st.db.Exec("UPDATE artifacts SET created_at='2026-12-11T01:00:00+02:00' WHERE url='old'"); err != nil {
		t.Fatal(err)
	}
	yieldEvidenceArtifact(t, st, "repeated-again", h2, s, 9, 0, "cowrie_file_download")
	yieldEvidenceArtifact(t, st, "empty", h3, s, 0, 0, "cowrie_file_download")
	yieldEvidenceArtifact(t, st, "at-end", h4, e, 9, 0, "cowrie_file_download")
	got := getYieldEvidence(t, st, s, e)
	if got.FirstRetainedHashes != 1 || got.DistinctRetainedHashes != 0 || got.MatchedReceipts != 0 {
		t.Fatalf("window or novel wrong: %+v", got)
	}
}

func TestIntelYieldCancellationAndInvalidBounds(t *testing.T) {
	st := newTestStore(t, "yield-bounds.db")
	when := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	if _, err := st.SevenDayIntelYield(t.Context(), when.Add(time.Nanosecond)); err == nil {
		t.Fatal("accepted partial day")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := st.SevenDayIntelYield(ctx, when); err == nil {
		t.Fatal("ignored canceled caller")
	}
}

func TestIntelYieldWireObservationsAreNotArchiveEvents(t *testing.T) {
	st := newTestStore(t, "yield-wire.db")
	s := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := s.AddDate(0, 0, 7)
	n := int64(3)
	// Repeated observations within one session count separately, but never become uploads.
	for i := 0; i < 5; i++ {
		ts := s.Add(time.Duration(i) * time.Second)
		var transfer ResearchTransferObservation
		switch i {
		case 0, 1:
			transfer = ResearchTransferObservation{Protocol: "scp", Outcome: "length_matched", DeclaredBytes: &n, ReceivedBytes: &n}
		case 2:
			transfer = ResearchTransferObservation{Protocol: "sftp", Outcome: "closed_unknown", ReceivedBytes: &n}
		case 3:
			transfer = ResearchTransferObservation{Protocol: "scp", Outcome: "partial", ReceivedBytes: &n}
		case 4:
			ts = end
			transfer = ResearchTransferObservation{Protocol: "sftp", Outcome: "closed_unknown"}
		}
		if err := st.RecordResearchSensorObservations(t.Context(), []ResearchSensorObservation{{SessionID: "private", SrcIP: "192.0.2.12", TS: ts, Transfer: transfer}}); err != nil {
			t.Fatal(err)
		}
	}
	e := getYieldEvidence(t, st, s, end)
	if len(e.ProtocolObservations) != 3 || e.MatchedReceipts != 0 || e.ByKind[0].Events != 0 {
		t.Fatalf("mixed wire and archives: %+v", e)
	}
	if e.ProtocolObservations[0] != (IntelYieldProtocol{"scp", "length_matched", 2}) || e.ProtocolObservations[1] != (IntelYieldProtocol{"scp", "partial_unknown", 1}) || e.ProtocolObservations[2] != (IntelYieldProtocol{"sftp", "closed_unknown", 1}) {
		t.Fatalf("wrong wire observations: %+v", e.ProtocolObservations)
	}
}

func TestIntelYieldReasonsCollapseUntrustedText(t *testing.T) {
	st := newTestStore(t, "yield-reasons.db")
	s := time.Date(2025, 2, 11, 0, 0, 0, 0, time.UTC)
	for i, r := range []string{"missing_source", "missing_source", "private-operator-detail", strings.Repeat("private", 5000)} {
		yieldEvidenceFixture(t, st, s, fmt.Sprint("session", i), "file_upload", "{}", strings.Repeat("b", 64), "failed", r, 0)
	}
	yieldEvidenceFixture(t, st, s, "absent", "file_upload", "{}", strings.Repeat("b", 64), "", "", 0)
	e := getYieldEvidence(t, st, s, s.AddDate(0, 0, 7))
	if len(e.OutcomeReasons) != 3 {
		t.Fatalf("wrong bounded reasons: %+v", e.OutcomeReasons)
	}
	found := map[string]int64{}
	for _, r := range e.OutcomeReasons {
		if r.Kind != "upload" {
			t.Error(r)
		}
		found[r.Reason] = r.Events
	}
	if found["missing_source"] != 2 || found["unspecified"] != 2 || found["no_capture_job"] != 1 {
		t.Fatalf("wrong reason counts: %+v", found)
	}
	if b, _ := json.Marshal(e); strings.Contains(string(b), "private") {
		t.Fatal("untrusted detail leaked")
	}
}
