package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The ledger may have been imported with offsets and variable fractional widths.
// Last attempt replaces creation time for the feed, even across a date boundary.
func TestPayloadQuarantineExactTimesAndSourcePrecedence(t *testing.T) {
	s := newTestStore(t, "activity.db")
	start := time.Date(2026, 11, 1, 0, 0, 0, 17, time.UTC)
	end := start.Add(time.Hour)
	for i, row := range [][3]string{
		{"too-early", "2026-11-01T23:59:00.000000016+23:59", ""},
		{"offset-ahead", "2026-11-01T23:59:00.000000017+23:59", ""},
		{"offset-behind", "2026-10-31T00:01:00.000000017-23:59", ""},
		{"retried", "2025-01-01T00:00:00Z", "2026-11-01T00:15:00Z"},
		{"at-end", "2026-11-01T00:00:01Z", "2026-11-01T01:00:00.000000017Z"},
	} {
		_, err := s.db.Exec(`INSERT INTO artifacts(ts,url,session_id,origin,status,created_at,last_fetch_attempt_at)
VALUES(?,?,?,'quarantine_fetch','pending',?,?)`, row[1], fmt.Sprintf("inert:%d", i), row[0], row[1], row[2])
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range []string{"quarantine", "transfers", "all"} {
		got, err := s.PayloadActivity(t.Context(), start, end, scope, 10)
		if err != nil || len(got) != 3 || got[0].SessionID != "retried" || got[1].SessionID != "offset-behind" || got[2].SessionID != "offset-ahead" {
			t.Fatalf("%s: %+v, %v", scope, got, err)
		}
	}
}

func TestPayloadQuarantineUsesTimeRange(t *testing.T) {
	s := newTestStore(t, "activity.db")
	if err := s.ensureArtifactsTable(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, scope := range []string{"quarantine", "transfers", "all"} {
		q, args, err := payloadActivityQuery(now.Add(-time.Hour), now, scope, 5)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := s.db.Query("EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		seeks := 0
		for rows.Next() {
			var a, b, c int
			var detail string
			if err := rows.Scan(&a, &b, &c, &detail); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(detail, "SEARCH artifacts") && strings.Contains(detail, "idx_artifacts_activity_time") && strings.Contains(detail, ">?") && strings.Contains(detail, "<?") {
				seeks++
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		if seeks < 2 {
			t.Errorf("%s missing separate bounded UTC and offset timestamp seeks", scope)
		}
	}
}

func BenchmarkQuarantineHistoricalWindow(b *testing.B) {
	benchmarkQuarantineWindow(b, "2025-01-01T00:00:00Z")
}

// Typical recent backlog: timestamps just two hours before the query window.
// The offset-safe coarse band alone still walked this whole UTC history.
func BenchmarkQuarantineRecentWindow(b *testing.B) {
	benchmarkQuarantineWindow(b, "2026-10-31T21:00:00Z")
}

func benchmarkQuarantineWindow(b *testing.B, old string) {
	s, err := Open(filepath.Join(b.TempDir(), "activity.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err = s.ensureArtifactsTable(); err != nil {
		b.Fatal(err)
	}
	_, err = s.db.Exec(`WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<30000)
INSERT INTO artifacts(ts,url,origin,status,created_at,last_fetch_attempt_at)
SELECT ?1,'inert:'||x,'quarantine_fetch','pending',?1,
CASE WHEN x%2=0 THEN ?1 ELSE NULL END FROM n`, old)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for _, scope := range []string{"quarantine", "all"} {
		b.Run(scope, func(b *testing.B) {
			for b.Loop() {
				if _, err := s.PayloadActivity(b.Context(), now.Add(-time.Hour), now, scope, 10); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The new access path is an ordinary lazy index, not a data migration. An
// existing deployment already stamped at the current version must get it too.
func TestPayloadActivityExistingStoreBuildsIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.currentSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DROP INDEX idx_artifacts_activity_time"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	now := time.Now()
	if _, err := next.PayloadActivity(t.Context(), now.Add(-time.Hour), now, "quarantine", 1); err != nil {
		t.Fatal(err)
	}
	v2, err := next.currentSchemaVersion()
	if err != nil || v != v2 {
		t.Fatalf("index changed schema version %d to %d: %v", v, v2, err)
	}
}
