package store

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestArchiveSignalsEvidenceAndFirstSighting(t *testing.T) {
	s := newTestStore(t, "signals.db")
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture A")))
	second := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture B")))
	for i, closeReason := range []string{"connection_lost", "closed", "closed", "hard_timeout", "closed", "closed"} {
		h := hash
		if i == 2 || i == 4 {
			h = second
		}
		e := &models.Event{TS: now.Add(time.Duration(i) * time.Second), Source: models.SourceCowrie, Kind: models.KindFileUp, SessionID: fmt.Sprintf("s%d", i), SrcIP: "192.0.2.11", SHA256: h, Filename: "private-name", Raw: fmt.Sprintf(`{"eventid":"cowrie.session.file_upload","sftp_close_reason":%q}`, closeReason)}
		if err := s.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DiscoverFileCaptures(t.Context(), 100); err != nil {
		t.Fatal(err)
	}
	claimAt := now.Add(time.Minute)
	jobs, err := s.ClaimFileCaptures(t.Context(), claimAt, 10, time.Minute)
	if err != nil || len(jobs) != 6 {
		t.Fatalf("claim: %d %v", len(jobs), err)
	}
	for i, job := range jobs[:5] {
		r := FileCaptureResult{Status: FileCaptureArchived, SHA256: job.ExpectedSHA256, SizeBytes: 9, LocalPath: "/private/path"}
		if i == 2 {
			r = FileCaptureResult{Status: FileCaptureRejected, Reason: FileCaptureEmpty}
		}
		if err := s.CompleteFileCapture(t.Context(), job, claimAt.Add(time.Duration(i+1)*time.Second), r); err != nil {
			t.Fatal(err)
		}
	}
	want := []struct {
		h             string
		first, closed bool
	}{{second, true, true}, {hash, false, true}, {hash, true, false}}
	for range 2 {
		rows, err := s.RecentArchiveSignals(t.Context())
		if err != nil || len(rows) != len(want) {
			t.Fatalf("got %+v %v", rows, err)
		}
		for i, w := range want {
			if rows[i].SHA256 != w.h || rows[i].FirstHash != w.first || rows[i].ClosedSFTP != w.closed || rows[i].Size != 9 || rows[i].ArchivedAt.IsZero() {
				t.Errorf("row %d: %+v", i, rows[i])
			}
		}
	}
	// Move the original first sighting outside the recent scan. The newest
	// duplicate must not be relabeled as newly observed just because of paging.
	for i := 0; i < archiveSignalsScan+1; i++ {
		_, err := s.db.Exec(`INSERT INTO artifacts(ts,url,local_path,sha256,size_bytes,origin,status,created_at) VALUES(?,?,?,?,?,'cowrie_file_download','fetched',?)`, captureTime(now), fmt.Sprintf("fixture:%d", i), "/elsewhere", hash, 9, captureTime(now))
		if err != nil {
			t.Fatal(err)
		}
	}
	if rows, err := s.RecentArchiveSignals(t.Context()); err != nil || len(rows) != 0 {
		t.Fatalf("window falsely promoted duplicate: %+v %v", rows, err)
	}
}

func TestArchiveSignalsEligibilityAndPageCap(t *testing.T) {
	s := newTestStore(t, "eligibility.db")
	now := captureTime(time.Now().UTC())
	h := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture")))
	add := func(name, origin, status, path, hash string, size int) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO artifacts(ts,url,local_path,sha256,size_bytes,origin,status,created_at) VALUES(?,?,?,?,?,?,?,?)`, now, name, path, hash, size, origin, status, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []struct {
		origin, status, path, hash string
		size                       int
	}{
		{"quarantine_fetch", "fetched", "/private", h, 2}, {"cowrie_file_download", "pending", "/private", h, 2},
		{"cowrie_file_download", "fetched", "", h, 2}, {"cowrie_file_download", "fetched", "/private", h, 0},
		{"cowrie_file_download", "fetched", "/private", h + "\x00private", 1},
	} {
		add(fmt.Sprint(v), v.origin, v.status, v.path, v.hash, v.size)
	}
	if rows, err := s.RecentArchiveSignals(t.Context()); err != nil || len(rows) > 0 {
		t.Fatalf("ineligible rows: %+v %v", rows, err)
	}
	for i := range archiveSignalsLimit + 5 {
		add(fmt.Sprintf("sample-%d", i), "cowrie_file_download", "fetched", "/private", fmt.Sprintf("%064x", i), 1)
	}
	rows, err := s.RecentArchiveSignals(t.Context())
	if err != nil || len(rows) != archiveSignalsLimit {
		t.Fatalf("bounded page: %+v %v", rows, err)
	}
	for i, r := range rows {
		if !r.FirstHash || r.ClosedSFTP || r.SHA256 != fmt.Sprintf("%064x", archiveSignalsLimit+4-i) {
			t.Fatalf("order or classification: %+v", r)
		}
	}
}
