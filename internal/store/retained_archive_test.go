package store

import (
	"database/sql"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

// Alerts use the first retained insertion; yield uses the earliest retained
// archive clock instead. Eligibility is identical, not limited to event jobs.
func TestFirstRetainedCowrieArchivesAcrossViews(t *testing.T) {
	st := newTestStore(t, "first-retained.db")
	start := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	end := start.Add(2 * time.Hour)
	add := func(key string, digest string, origin string, epoch int, size, path any, ts string) {
		t.Helper()
		if _, err := st.db.Exec(`INSERT INTO artifacts(url,sha256,origin,fetch_epoch,size_bytes,local_path,ts,created_at,status)
VALUES(?,?,?,?,?,?,?,?,'fetched')`, key, digest, origin, epoch, size, path, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	const linked, fallback = "cowrie_file_download", "cowrie_download"
	const path = "/inert"
	digest := func(i int) string { return fmt.Sprintf("%064x", i) }
	older := start.Add(-time.Nanosecond)
	b := start.Add(time.Minute)
	laterID := start.Add(5 * time.Minute)
	earlierID := start.Add(time.Hour + time.Minute)
	// This older fallback is inside the lexical window, but before it in UTC.
	add("fallback-old", digest(1), fallback, 0, 17, path, older.In(time.FixedZone("test", 10*3600)).Format(time.RFC3339Nano))
	add("event-repeat", digest(1), linked, 0, 17, path, captureTime(start))
	// Fallback-only digest and a local date prefix of tomorrow.
	add("fallback-only", digest(2), fallback, 0, 17, path, b.In(time.FixedZone("test", 14*3600)).Format(time.RFC3339Nano))
	add("inserted-first", digest(3), linked, 0, 17, path, captureTime(earlierID))
	add("archived-earlier", digest(3), fallback, 0, 17, path, captureTime(laterID))
	add("not-epoch-zero", digest(4), linked, 1, 17, path, captureTime(older))
	add("first-real", digest(4), linked, 0, 17, path, captureTime(earlierID))
	add("zero-bytes", digest(5), linked, 0, 0, path, captureTime(b))
	add("fractional", digest(6), linked, 0, 1.5, path, captureTime(b))
	add("blob-path", digest(7), linked, 0, 17, []byte(path), captureTime(b))
	add("refetch", digest(8), linked, 1, 17, path, captureTime(b))
	add("bad-digest", digest(9)+"\x00x", linked, 0, 17, path, captureTime(b))
	add("unrelated", digest(10), "quarantine_fetch", 0, 17, path, captureTime(b))
	add("at-end", digest(11), fallback, 0, 17, path, captureTime(end))

	rows, err := st.RecentArchiveSignals(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	signals := map[string]time.Time{}
	for _, r := range rows {
		if !r.FirstHash || r.ClosedSFTP {
			t.Fatalf("wrong signal: %+v", r)
		}
		signals[r.SHA256] = r.ArchivedAt
	}
	if want := map[string]time.Time{digest(1): older, digest(2): b, digest(3): earlierID, digest(4): earlierID, digest(11): end}; !maps.Equal(signals, want) || len(rows) != len(want) {
		t.Errorf("first retained insertion: got %v, want %v", signals, want)
	}
	hours, err := st.ResearchHourYieldBetween(t.Context(), start, end)
	if err != nil {
		t.Fatal(err)
	}
	if len(hours) != 2 || !hours[0].Start.Equal(start) || hours[0].NewArchiveHashes != 2 || !hours[1].Start.Equal(start.Add(time.Hour)) || hours[1].NewArchiveHashes != 1 {
		t.Errorf("first retained archive hour: %+v", hours)
	}
	if got := getYieldEvidence(t, st, start, end).FirstRetainedHashes; got != 3 {
		t.Errorf("first retained count for same UTC bounds: %d, want 3", got)
	}
}

func TestArchiveSignalIndexUpgradePreservesOriginalQueries(t *testing.T) {
	st := newTestStore(t, "old-archive-index.db")
	ctx := t.Context()
	end := time.Now().UTC().Truncate(24 * time.Hour)
	start := end.AddDate(0, 0, -7)
	const old = `origin='cowrie_file_download' AND status='fetched'
AND local_path<>'' AND length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*' AND typeof(sha256)='text' AND length(CAST(sha256 AS BLOB))=64 AND typeof(size_bytes)='integer' AND size_bytes>0`
	const oldRecent = `SELECT id FROM artifacts INDEXED BY idx_archive_signal_recent WHERE ` + old + ` ORDER BY id DESC LIMIT 1`
	const oldByHash = `SELECT id FROM artifacts INDEXED BY idx_archive_signal_hash WHERE sha256=? AND ` + old + ` ORDER BY id LIMIT 1`
	if idx, err := indexNames(st); err != nil || !idx["idx_retained_archive_recent"] || !idx["idx_retained_archive_hash"] || idx["idx_archive_signal_recent"] || idx["idx_archive_signal_hash"] {
		t.Fatalf("fresh index set: %v %v", idx, err)
	}
	if _, err := st.db.Exec(`DROP INDEX idx_retained_archive_recent;
DROP INDEX idx_retained_archive_hash;
CREATE INDEX idx_archive_signal_recent ON artifacts(id) WHERE ` + old + `;
CREATE INDEX idx_archive_signal_hash ON artifacts(sha256,id) WHERE ` + old); err != nil {
		t.Fatal(err)
	}
	eventHash := strings.Repeat("b", 64)
	yieldEvidenceArtifact(t, st, "event-linked", eventHash, start, 2, 0, "cowrie_file_download")
	yieldEvidenceArtifact(t, st, "fallback-only", strings.Repeat("a", 64), start, 2, 0, "cowrie_download")
	// Prepare the old lookup on a separate connection and keep it open
	// through writable initialization. Both old index paths must still run.
	stmt, err := st.db.PrepareContext(ctx, oldByHash)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	var originalID int64
	if err := stmt.QueryRowContext(ctx, eventHash).Scan(&originalID); err != nil {
		t.Fatal(err)
	}
	// A read-only report against a pre-upgrade store must not need new indexes or install them.
	report, err := ReadSevenDayIntelYieldFile(ctx, st.path, end)
	if err != nil || report.Evidence.FirstRetainedHashes != 2 {
		t.Fatalf("before writable upgrade: %v, count=%d", err, report.Evidence.FirstRetainedHashes)
	}
	if idx, err := indexNames(st); err != nil || idx["idx_retained_archive_recent"] || idx["idx_retained_archive_hash"] || !idx["idx_archive_signal_recent"] || !idx["idx_archive_signal_hash"] {
		t.Fatalf("read-only report changed index set: %v %v", idx, err)
	}
	writable, err := Open(st.path)
	if err != nil {
		t.Fatal(err)
	}
	defer writable.Close()
	rows, err := writable.RecentArchiveSignals(ctx)
	if err != nil || len(rows) != 2 || !rows[0].FirstHash || !rows[1].FirstHash {
		t.Fatalf("upgraded alerts: %+v, %v", rows, err)
	}
	for _, row := range []*sql.Row{stmt.QueryRowContext(ctx, eventHash), writable.db.QueryRowContext(ctx, oldRecent)} {
		var id int64
		if err := row.Scan(&id); err != nil || id != originalID {
			t.Fatalf("legacy lookup failed after upgrade: id=%d want=%d, %v", id, originalID, err)
		}
	}
}

// Verify the actual statements, not just the presence of index names: the
// duplicate check must not scan history once per in-window connection.
func TestRetainedEvidenceIndexedPlans(t *testing.T) {
	st := newTestStore(t, "retained-plans.db")
	if err := st.ensureArtifactsTable(); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 7)
	weekly, weekArgs := intelYieldAccessQuery(start, end, "[]")
	port, portArgs := sessionBehaviorPerPortQuery(start, end)
	for _, tc := range []struct {
		name, q string
		args    []any
		want    []string
	}{
		{"weekly cohort", weekly, weekArgs, []string{
			"idx_events_kind_ts (kind=? AND ts>? AND ts<?)", "idx_events_legacy_ts",
			"SEARCH prior USING INDEX idx_events_session (source=? AND session_id=? AND ts<?)",
		}},
		{"port evidence", port, portArgs, []string{
			"idx_events_kind_ts (kind=? AND ts>? AND ts<?)", "idx_events_session (source=? AND session_id=?)",
			"idx_artifacts_url_epoch (url=? AND fetch_epoch=?)",
		}},
		{"archive time", firstRetainedCowrieArchivesSQL, firstRetainedArchiveArgs(start, end), []string{
			"idx_artifacts_created (created_at>? AND created_at<?)", "idx_artifacts_sha256 (sha256=?)",
		}},
		{"archive sequence", archiveSignalsSQL, []any{archiveSignalsScan, archiveSignalsLimit}, []string{
			"idx_retained_archive_recent", "idx_retained_archive_hash (sha256=?)",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := st.db.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+tc.q, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var plan strings.Builder
			for rows.Next() {
				var a, b, c int
				var detail string
				if err := rows.Scan(&a, &b, &c, &detail); err != nil {
					t.Fatal(err)
				}
				plan.WriteString(detail + "\n")
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(plan.String(), want) {
					t.Errorf("missing %q in plan:\n%s", want, plan.String())
				}
			}
		})
	}
}
