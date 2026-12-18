package web

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func requestActivity(t *testing.T, handler http.Handler, scope string) payloadActivityResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/capture?activity="+scope, nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "omit-this") {
		t.Fatalf("activity %q: %d %s", scope, rec.Code, rec.Body)
	}
	var resp payloadActivityResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.SampledAt.IsZero() {
		t.Fatal("payload activity omitted the sample boundary")
	}
	return resp
}

func TestPayloadActivityArchiveEvidenceAndCloseReasons(t *testing.T) {
	s := newIntelTestServer(t, nil)
	s.evidenceDir = t.TempDir()
	routes := s.routes()
	ctx, now := t.Context(), time.Now().UTC()
	// A parseable header that declares a segment longer than the archive.
	body := archiveELFFixture()[:200]
	hash := fmt.Sprintf("%x", sha256.Sum256(body))
	path := filepath.Join(s.evidenceDir, "cowrie", hash)
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	for i, reason := range []string{"closed", "session_timeout", "idle_timeout", "hard_timeout", "connection_lost", "omit-this"} {
		raw := `{"eventid":"cowrie.session.file_upload","sftp_close_reason":"` + reason + `","filename":"omit-this"}`
		e := &models.Event{TS: now.Add(time.Duration(i-8) * time.Second), Source: models.SourceCowrie, Kind: models.KindFileUp,
			SessionID: "upload", SrcIP: "192.0.2.15", SHA256: hash, Filename: "omit-this", Raw: raw}
		if err := s.st.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.st.DiscoverFileCaptures(ctx, 100); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.st.ClaimFileCaptures(ctx, now, 10, time.Minute)
	if err != nil || len(jobs) != 6 {
		t.Fatalf("claim: %d %v", len(jobs), err)
	}
	for _, job := range jobs {
		if err := s.st.CompleteFileCapture(ctx, job, now.Add(time.Second), store.FileCaptureResult{Status: store.FileCaptureArchived, SHA256: hash, SizeBytes: int64(len(body)), LocalPath: path}); err != nil {
			t.Fatal(err)
		}
	}
	rows := requestActivity(t, routes, "uploads").Rows
	if len(rows) != 6 {
		t.Fatalf("upload rows: %+v", rows)
	}
	for i, want := range []string{"", "connection_lost", "hard_timeout", "idle_timeout", "session_timeout", "closed"} {
		row := rows[i]
		if row.SFTPCloseReason != want || row.Activity != "upload" || row.Status != "archived" || row.SHA256 != hash || row.Duplicate != (i < 5) || row.Integrity != "Truncated ELF" {
			t.Errorf("upload[%d] = %+v, want reason %q, all but first duplicate", i, row, want)
		}
	}
	for _, target := range []string{"/api/intel/session?id=upload", "/api/intel/timeline", "/api/intel/research/archive?id=upload"} {
		r := httptest.NewRecorder()
		routes.ServeHTTP(r, httptest.NewRequest(http.MethodGet, target, nil))
		if r.Code != http.StatusOK || strings.Count(r.Body.String(), "hard_timeout") != 1 || strings.Contains(r.Body.String(), `"sftpCloseReason":"omit-this"`) {
			t.Fatalf("%s: %d %s", target, r.Code, r.Body)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := requestActivity(t, routes, "uploads").Rows[0].Integrity; got != "File unavailable" {
		t.Fatalf("removed file integrity = %q", got)
	}
}

func TestPayloadActivityScopesAndFailures(t *testing.T) {
	s := newIntelTestServer(t, nil)
	routes := s.routes()
	now := time.Now().UTC()
	add := func(when time.Time, raw string) {
		t.Helper()
		e := &models.Event{Source: models.SourceCowrie, Kind: models.KindFileDown, TS: when, SessionID: "files", Raw: raw, Filename: "omit-this", SHA256: strings.Repeat("b", 64)}
		if err := s.st.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	add(now.Add(-80*time.Minute), `{"eventid":"cowrie.session.file_download","url":"https://omit-this.invalid/f","sftp_close_reason":"hard_timeout"}`)
	add(now.Add(-40*time.Minute), `{"eventid":"cowrie.session.file_download.failed","url":"http://omit-this.invalid/a","duplicate":"true"}`)
	add(now.Add(-30*time.Minute), `{"eventid":"cowrie.session.file_download","message":"Saved stdin contents with SHA-256: abcd","duplicate":true}`)
	for i := 0; i < activityPageSize; i++ {
		add(now.Add(-time.Duration(i+1)*time.Second), `{"eventid":"cowrie.session.file_download","message":"Saved redir contents with SHA-256: abcd","destfile":"/omit-this"}`)
	}
	add(now.Add(-time.Millisecond), `{"eventid":`)
	for _, a := range []store.Artifact{
		{URL: "https://omit-this.invalid/q", Status: "failed_permanently", Origin: "quarantine_fetch", Detail: "omit-this", TS: now.Add(-time.Minute)},
		{URL: "tty:omit-this", Status: "fetched", Origin: "cowrie_tty", TS: now.Add(-time.Minute)},
	} {
		if err := s.st.RecordArtifact(a); err != nil {
			t.Fatal(err)
		}
	}
	all := requestActivity(t, routes, "all")
	if len(all.Rows) != activityPageSize || !all.HasMore || all.Rows[0].Activity != "unknown" && all.Rows[0].Activity != "quarantine" {
		t.Fatalf("unbounded or misclassified rows: %d, first %+v", len(all.Rows), all.Rows[0])
	}
	transfers := requestActivity(t, routes, "transfers")
	if transfers.HasMore || len(transfers.Rows) != 3 || transfers.Summary.Failed != 1 {
		t.Fatalf("wrong transfer set: %+v", transfers)
	}
	downs := requestActivity(t, routes, "downloads").Rows
	if len(downs) != 2 || downs[0].Activity != "download_failed" || downs[0].Duplicate || downs[0].SHA256 != "" || downs[1].Activity != "download" || downs[1].SFTPCloseReason != "" {
		t.Fatalf("download evidence: %+v", downs)
	}
	if r := requestActivity(t, routes, "downloads&window=1h"); len(r.Rows) != 1 || r.Rows[0].Activity != "download_failed" {
		t.Fatalf("window: %+v", r)
	}
	if r := requestActivity(t, routes, "local"); !r.HasMore || r.Rows[0].Activity != "redirect" {
		t.Fatalf("local events: %+v", r)
	}
	if r := requestActivity(t, routes, "quarantine"); len(r.Rows) != 1 || r.Rows[0].Status != "failed_permanently" {
		t.Fatalf("quarantine: %+v", r)
	}
	declared, received := int64(1024), int64(0)
	if err := s.st.RecordResearchSensorObservations(t.Context(), []store.ResearchSensorObservation{{SessionID: "files", TS: now.Add(-time.Second), SrcIP: "192.0.2.20", Transfer: store.ResearchTransferObservation{Protocol: "scp", Outcome: "partial", DeclaredBytes: &declared, ReceivedBytes: &received}}}); err != nil {
		t.Fatal(err)
	}
	wire := requestActivity(t, routes, "outcomes").Rows
	if len(wire) != 1 || wire[0].Status != "partial" || wire[0].ReceivedBytes == nil || *wire[0].ReceivedBytes != 0 || wire[0].DeclaredBytes == nil || *wire[0].DeclaredBytes != 1024 {
		t.Fatalf("protocol outcomes: %+v", wire)
	}
	for _, q := range []string{"bogus", "uploads&window=91d"} {
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/capture?activity="+q, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", q, rec.Code)
		}
	}
}

// Reject malformed requests before any all-history capture summary scan.
// A closed database here makes an accidental scan observable.
func TestPayloadActivityRejectsBadFilterBeforeScanning(t *testing.T) {
	s := newIntelTestServer(t, nil)
	if err := s.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"activity=typo", "activity=uploads&window=91d", "activity=uploads&window=90m", "activity=uploads&window=-1", "activity=uploads&window=0", "activity=uploads&window=768614336404564651d"} {
		r := httptest.NewRecorder()
		s.handleCapture(r, httptest.NewRequest(http.MethodGet, "/api/capture?"+q, nil))
		if r.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400 before querying", q, r.Code)
		}
	}
}
