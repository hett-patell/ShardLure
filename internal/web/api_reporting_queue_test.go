package web

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/intel/threatfox"
	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func getReportingQueue(t *testing.T, s *Server) (reportingQueueResponse, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleReportingQueue(w, httptest.NewRequest(http.MethodGet, "/api/intel/reporting-queue", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("queue returned %d: %s", w.Code, w.Body.String())
	}
	var out reportingQueueResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out, w.Body.String()
}

func queueTestProvider(t *testing.T, got reportingQueueResponse, id store.ReportingQueueProvider) reportingQueueProvider {
	t.Helper()
	for _, p := range got.Providers {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("missing provider %s: %+v", id, got.Providers)
	return reportingQueueProvider{}
}

func queueTestDecision(t *testing.T, got reportingQueueResponse, kind, value string, provider store.ReportingQueueProvider, want string) reportingQueueDecision {
	t.Helper()
	for _, row := range got.Rows {
		if row.Kind == kind && row.Value == value {
			d := row.Decisions[provider]
			if d.State != want || (want != "" && d.Reason == "") {
				t.Fatalf("%s %s %s = %+v, want %q with reason when checked", kind, value, provider, d, want)
			}
			return d
		}
	}
	t.Fatalf("missing indicator %s %s", kind, value)
	return reportingQueueDecision{}
}

func queueTestMissing(t *testing.T, got reportingQueueResponse, value string) {
	t.Helper()
	for _, row := range got.Rows {
		if row.Value == value {
			t.Fatalf("unexpected indicator: %+v", row)
		}
	}
}

func queueTestSample(t *testing.T, detail string) (string, string, int64) {
	t.Helper()
	data := []byte("#!/bin/sh\n# " + detail + "\n# Synthetic classifier fixture; not an executable payload.\n")
	path := filepath.Join(t.TempDir(), "private-capture-path")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return path, hex.EncodeToString(sum[:]), int64(len(data))
}

func queueTestArtifact(t *testing.T, s *Server, value, path, hash string, size int64, at time.Time) {
	t.Helper()
	if err := s.st.RecordArtifact(store.Artifact{
		TS: at, URL: value, Origin: "quarantine_fetch", Status: "fetched",
		SHA256: hash, SizeBytes: size, LocalPath: path, SrcIP: "9.9.9.9", SessionID: "private-capture-session",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReportingQueueCombinesExactDecisionsWithoutExport(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "queue must not contact providers", http.StatusInternalServerError)
	}))
	defer upstream.Close()
	s := newIntelTestServer(t, map[string]string{settings.KeyBazaar: "private-key-value"})
	s.abuseEndpoint, s.urlhausEndpointDefault, s.urlhausLookupEndpointDefault = upstream.URL, upstream.URL, upstream.URL
	now := time.Now().UTC().Add(-time.Hour)
	plain, plainHash, plainSize := queueTestSample(t, "unattributed synthetic script")
	mapped, mappedHash, mappedSize := queueTestSample(t, "redtail synthetic classifier marker")
	const candidateURL = "https://downloads.bad.tld/no-family"
	const vettedURL = "https://45.155.205.10/new"
	const queuedURL = "https://downloads.bad.tld/prior"
	const acceptedURL = "https://downloads.bad.tld/accepted"
	const credentialURL = "https://wire-user:private-url-password@downloads.bad.tld/file"
	const queryURL = "https://downloads.bad.tld/file?token=private-url-query"
	queueTestArtifact(t, s, candidateURL, plain, plainHash, plainSize, now)
	queueTestArtifact(t, s, vettedURL, mapped, mappedHash, mappedSize, now)
	queueTestArtifact(t, s, credentialURL, plain, plainHash, plainSize, now)
	queueTestArtifact(t, s, queryURL, plain, plainHash, plainSize, now)
	for _, row := range []struct{ url, status string }{
		{queuedURL, store.URLhausStatusAlreadyQueued},
		{acceptedURL, "ok"},
		{queryURL, store.URLhausStatusAlreadyListed},
	} {
		if err := s.st.RecordURLhausSubmission(row.url, row.status, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.st.RecordThreatFoxSubmission(queuedURL, threatfox.IOCTypeURL, "elf.redtail", "submitted", now); err != nil {
		t.Fatal(err)
	}
	if err := s.st.RecordThreatFoxSubmission(mappedHash, threatfox.IOCTypeSHA256, "elf.redtail", "duplicate", now); err != nil {
		t.Fatal(err)
	}

	out, raw := getReportingQueue(t, s)
	queueTestDecision(t, out, "url", candidateURL, store.ReportingQueueURLhaus, "rejected")
	queueTestDecision(t, out, "url", vettedURL, store.ReportingQueueURLhaus, "eligible")
	reject := queueTestDecision(t, out, "url", candidateURL, store.ReportingQueueThreatFox, "rejected")
	if !strings.Contains(reject.Reason, "Malpedia") {
		t.Fatalf("expected the ThreatFox family gate, got %+v", reject)
	}
	queueTestMissing(t, out, plainHash)
	queueTestMissing(t, out, "downloads.bad.tld")
	queueTestDecision(t, out, "url", vettedURL, store.ReportingQueueThreatFox, "eligible")
	queueTestDecision(t, out, "ip:port", "45.155.205.10:443", store.ReportingQueueThreatFox, "eligible")
	queueTestDecision(t, out, "ip:port", "45.155.205.10:443", store.ReportingQueueAbuseIPDB, "")
	queueTestDecision(t, out, "sha256", mappedHash, store.ReportingQueueThreatFox, "already_listed")
	queued := queueTestDecision(t, out, "url", queuedURL, store.ReportingQueueURLhaus, "already_listed")
	if !strings.Contains(queued.Reason, "queued") || queued.At != now.Format(time.RFC3339Nano) {
		t.Fatalf("legacy queued receipt lost its provenance: %+v", queued)
	}
	queueTestDecision(t, out, "url", queuedURL, store.ReportingQueueThreatFox, "submitted")
	queueTestDecision(t, out, "url", acceptedURL, store.ReportingQueueURLhaus, "submitted")
	queueTestDecision(t, out, "url", acceptedURL, store.ReportingQueueThreatFox, "")
	for _, secret := range []string{"private-key-value", "private-capture-path", "private-capture-session", "private-url-password", "private-url-query", "Synthetic classifier fixture"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("queue exposed %q", secret)
		}
	}
	if urlhaus, err := s.st.ListURLhausSubmissions(0); err != nil || len(urlhaus) != 3 {
		t.Fatalf("read mutated URLhaus receipts: %v, %v", urlhaus, err)
	}
	if fox, err := s.st.ListThreatFoxSubmissions(0); err != nil || len(fox) != 2 {
		t.Fatalf("read mutated ThreatFox receipts: %v, %v", fox, err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("queue made %d outbound requests", got)
	}
}

func TestReportingQueueRespectsAbuseIPDBRewindow(t *testing.T) {
	st, keys := seedReportSources(t, false)
	s := New(st, keys, "127.0.0.1:0", Options{AbuseReportEnabled: true, AbuseMinProbe: 60, AbuseRewindowHours: 24})
	now := time.Now().UTC()
	const ip = "8.8.8.8"
	const weakIP = "9.9.9.9"
	const staleIP = "4.2.2.2"
	events := []*models.Event{
		{TS: now.Add(-time.Minute), Source: models.SourceJournal, ActorID: "journal:" + weakIP, SrcIP: weakIP, Kind: models.KindFailedPass},
		{TS: now.Add(-8 * 24 * time.Hour), Source: models.SourceJournal, ActorID: "journal:" + staleIP, SrcIP: staleIP, Kind: models.KindFailedPass},
	}
	if err := st.AppendEventsAndUpsertActorsAgg(events, nil); err != nil {
		t.Fatal(err)
	}
	out, _ := getReportingQueue(t, s)
	queueTestDecision(t, out, "ip", ip, store.ReportingQueueAbuseIPDB, "eligible")
	queueTestDecision(t, out, "ip", weakIP, store.ReportingQueueAbuseIPDB, "rejected")
	queueTestMissing(t, out, staleIP)

	recent := now.Add(-time.Hour)
	if err := st.RecordAbuseIPDBReport(ip, "reported", 100, []int{18, 22}, recent); err != nil {
		t.Fatal(err)
	}
	out, _ = getReportingQueue(t, s)
	report := queueTestDecision(t, out, "ip", ip, store.ReportingQueueAbuseIPDB, "submitted")
	if report.At != recent.Format(time.RFC3339Nano) || !strings.Contains(report.Reason, "still blocks") {
		t.Fatalf("report did not retain dedup receipt time: %+v", report)
	}

	old := now.Add(-48 * time.Hour)
	for _, reported := range []string{ip, staleIP} {
		if err := st.RecordAbuseIPDBReport(reported, "reported", 100, nil, old); err != nil {
			t.Fatal(err)
		}
	}
	out, _ = getReportingQueue(t, s)
	d := queueTestDecision(t, out, "ip", ip, store.ReportingQueueAbuseIPDB, "eligible")
	if !strings.Contains(d.Evidence, old.Format(time.RFC3339Nano)) {
		t.Fatalf("eligible re-report lost its previous receipt: %+v", d)
	}
	stale := queueTestDecision(t, out, "ip", staleIP, store.ReportingQueueAbuseIPDB, "submitted")
	if !strings.Contains(stale.Reason, "was not rechecked") {
		t.Fatalf("stale report implied current vetting: %+v", stale)
	}
}

func TestReportingQueueDistinguishesUnconfiguredAndMissingSources(t *testing.T) {
	t.Setenv(settings.KeyBazaar, "")
	t.Setenv(settings.KeyBazaarAlt, "")
	s := newIntelTestServer(t, map[string]string{settings.KeyURLhausActiveDays: "1"})
	now := time.Now().UTC()
	path, hash, size := queueTestSample(t, "redtail synthetic classifier marker")
	const fresh = "https://download.bad.tld/fresh"
	const stale = "https://download.bad.tld/last-week"
	const wider = "https://download.bad.tld/day-two"
	queueTestArtifact(t, s, fresh, path, hash, size, now.Add(-time.Hour))
	queueTestArtifact(t, s, stale, path, hash, size, now.Add(-7*24*time.Hour))
	queueTestArtifact(t, s, wider, path, hash, size, now.Add(-48*time.Hour))

	out, _ := getReportingQueue(t, s)
	for _, id := range []store.ReportingQueueProvider{store.ReportingQueueURLhaus, store.ReportingQueueThreatFox} {
		p := queueTestProvider(t, out, id)
		if p.Enabled || !p.Available || !strings.Contains(p.Note, "not configured") {
			t.Fatalf("unconfigured source should still be locally available: %+v", p)
		}
		queueTestDecision(t, out, "url", fresh, id, "not_rechecked")
	}
	queueTestDecision(t, out, "url", wider, store.ReportingQueueURLhaus, "")
	queueTestDecision(t, out, "url", wider, store.ReportingQueueThreatFox, "not_rechecked")
	queueTestMissing(t, out, stale)
	queueTestMissing(t, out, hash)

	if err := s.keys.Set(settings.KeyBazaar, "key"); err != nil {
		t.Fatal(err)
	}
	if err := s.st.WithTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`DROP TABLE threatfox_submissions`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	out, raw := getReportingQueue(t, s)
	queueTestDecision(t, out, "url", fresh, store.ReportingQueueURLhaus, "eligible")
	queueTestDecision(t, out, "url", fresh, store.ReportingQueueThreatFox, "")
	fox := queueTestProvider(t, out, store.ReportingQueueThreatFox)
	if !fox.Enabled || fox.Available || !strings.Contains(fox.Note, "unavailable") || strings.Contains(raw, "no such table") {
		t.Fatalf("bad partial-source state: %+v", fox)
	}
	if err := s.st.WithTx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='threatfox_submissions'`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return fmt.Errorf("queue recreated the missing ThreatFox ledger")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReportingQueueBoundsSamplesButMatchesExactOlderReceipts(t *testing.T) {
	s := newIntelTestServer(t, map[string]string{settings.KeyBazaar: "key"})
	now := time.Now().UTC().Add(-time.Hour)
	path, hash, size := queueTestSample(t, "unattributed synthetic script")
	candidate := func(i int) string { return fmt.Sprintf("https://samples.bad.tld/fetch-%02d", i) }
	recorded := func(i int) string { return fmt.Sprintf("https://samples.bad.tld/receipt-%02d", i) }
	for i := range maxURLhausCandidates + 2 {
		queueTestArtifact(t, s, candidate(i), path, hash, size, now.Add(-time.Duration(i)*time.Minute))
	}
	for i := range reportingQueueHistoryLimit + 2 {
		if err := s.st.RecordURLhausSubmission(recorded(i), "ok", now.Add(-time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	last := reportingQueueHistoryLimit + 1
	if err := s.st.RecordThreatFoxSubmission(recorded(last), threatfox.IOCTypeURL, "elf.redtail", "duplicate", now); err != nil {
		t.Fatal(err)
	}

	out, _ := getReportingQueue(t, s)
	queueTestDecision(t, out, "url", candidate(maxURLhausCandidates-1), store.ReportingQueueURLhaus, "rejected")
	queueTestMissing(t, out, candidate(maxURLhausCandidates+1))
	queueTestDecision(t, out, "url", recorded(reportingQueueHistoryLimit-1), store.ReportingQueueURLhaus, "submitted")
	queueTestMissing(t, out, recorded(reportingQueueHistoryLimit))
	queueTestDecision(t, out, "url", recorded(last), store.ReportingQueueURLhaus, "submitted")
	queueTestDecision(t, out, "url", recorded(last), store.ReportingQueueThreatFox, "already_listed")
}
