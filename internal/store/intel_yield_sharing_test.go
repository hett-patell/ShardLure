package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testIntelYieldSharingWindow(t *testing.T, s *Store, start, end time.Time) IntelYieldSharing {
	t.Helper()
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	out, err := readIntelYieldSharing(context.Background(), tx, start, end)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIntelYieldSharingClassifiesOnlyDocumentedTerminalReceipts(t *testing.T) {
	s := newTestStore(t, "intel-yield-sharing")
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 7)
	for _, r := range []struct {
		id, status string
		at         time.Time
	}{
		{"previous", "inserted", start.Add(-time.Nanosecond)},
		{"exact-start", "inserted", start},
		{"upserted", "inserted", start},
		{"upserted", "file_already_known", end.Add(-time.Nanosecond)},
		{"opaque", "SECRET-STATUS", start},
		{"in-next-week", "inserted", end},
	} {
		if err := s.RecordBazaarUpload(BazaarUpload{SHA256: r.id, UploadedAt: r.at, ResponseStatus: r.status}); err != nil {
			t.Fatal(err)
		}
	}
	for url, status := range map[string]string{"one": "ok", "two": "submitted", "three": "already_queued", "four": "already_listed", "opaque": "rejected-not-a-receipt"} {
		if err := s.RecordURLhausSubmission("https://private.invalid/"+url, status, start); err != nil {
			t.Fatal(err)
		}
	}
	for ioc, status := range map[string]string{"one": "ok", "two": "submitted", "three": "duplicate", "four": "ignored"} {
		if err := s.RecordThreatFoxSubmission("private-ioc-"+ioc, "url", "private-family", status, start); err != nil {
			t.Fatal(err)
		}
	}
	// A NULL key can be present while the v22 backfill is pending. Preserve
	// nanosecond precision and offsets; do not backfill it just to report.
	if _, err := s.db.Exec("UPDATE urlhaus_submissions SET submitted_at=?,submitted_at_key=NULL WHERE status='submitted'", "2026-12-18T05:29:59.999999999+05:30"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE threatfox_submissions SET submitted_at=?,submitted_at_key=NULL WHERE status='ok'", "2026-12-18T05:30:00+05:30"); err != nil {
		t.Fatal(err)
	}
	got := testIntelYieldSharingWindow(t, s, start, end)
	if got.AnalystConfirmedMalware != nil || got.AnalystVerdictNote == "" || got.LedgerScope == "" {
		t.Fatalf("claim without analyst verdict evidence: %+v", got)
	}
	want := []IntelYieldReceiptCounts{{1, 1, 1}, {2, 2, 1}, {1, 1, 1}}
	names := []string{"malwarebazaar", "urlhaus", "threatfox"}
	if len(got.Providers) != len(want) {
		t.Fatalf("providers=%+v", got.Providers)
	}
	for i, p := range got.Providers {
		if p.Provider != names[i] || !p.Available || p.Counts == nil || *p.Counts != want[i] {
			t.Errorf("provider %d: %+v, want %v", i, p, want[i])
		}
	}
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private.invalid", "private-ioc", "private-family", "SECRET-STATUS", "upserted"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("report leaks %q", secret)
		}
	}
	if !strings.Contains(string(body), `"analyst_confirmed_malware":null`) || !strings.Contains(string(body), `"failed_attempts":null`) {
		t.Fatalf("unavailable disposition/failures not explicit: %s", body)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM threatfox_submissions WHERE submitted_at_key IS NULL").Scan(&n); err != nil || n != 1 {
		t.Fatalf("backfilled from report n=%d err=%v", n, err)
	}
}

func TestIntelYieldSharingDistinguishesUnavailableAndZero(t *testing.T) {
	s := newTestStore(t, "intel-yield-sharing-unavailable")
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	if _, err := s.db.Exec("DROP TABLE urlhaus_submissions; INSERT INTO threatfox_submissions(ioc,ioc_type,malware,submitted_at,status) VALUES('private','domain','private','invalid time','ok')"); err != nil {
		t.Fatal(err)
	}
	out := testIntelYieldSharingWindow(t, s, start, start.AddDate(0, 0, 7))
	if len(out.Providers) != 3 {
		t.Fatalf("providers=%+v", out.Providers)
	}
	for i, p := range out.Providers {
		if i == 0 {
			if !p.Available || p.Counts == nil || *p.Counts != (IntelYieldReceiptCounts{}) {
				t.Errorf("expected recorded zero: %+v", p)
			}
		} else if p.Available || p.Counts != nil || p.Reason == "" {
			t.Errorf("expected unavailable, not zero: %+v", p)
		}
	}
	var exists int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='urlhaus_submissions'").Scan(&exists); err != nil || exists != 0 {
		t.Fatalf("report recreated optional ledger exists=%d err=%v", exists, err)
	}
}
