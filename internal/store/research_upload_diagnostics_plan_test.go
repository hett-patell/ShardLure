package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Synthetic week: 60,000 native Cowrie events, 12 sparse uploads. The benchmark
// runs the actual operator dashboard read (including job and wire counts).
func BenchmarkResearchUploadDiagnosticsSparseWeek(b *testing.B) {
	st, err := Open(filepath.Join(b.TempDir(), "research-upload.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 7)
	_, err = st.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<59999)
INSERT INTO events(ts,ts_unix_ns,source,kind,session_id)
SELECT strftime('%Y-%m-%dT%H:%M:%S',?+i*10,'unixepoch')||'.000000000Z',?+i*10000000000,
'cowrie', CASE WHEN i%5000=0 THEN 'file_upload' WHEN i%3=0 THEN 'connect' ELSE 'failed' END,
'fixture-'||(i/3) FROM n`, start.Unix(), start.UnixNano())
	if err != nil {
		b.Fatal(err)
	}
	if _, err = st.db.Exec("ANALYZE"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := st.ResearchUploadDiagnostics(b.Context(), start, end)
		if err != nil {
			b.Fatal(err)
		}
		var n int
		for _, row := range rows {
			n += row.Count
		}
		if n != 12 {
			b.Fatalf("got %d uploads; want 12", n)
		}
	}
}

func TestResearchUploadDiagnosticsBoundsNativeUploadIndex(t *testing.T) {
	st := newTestStore(t, "upload-diagnostics-plan")
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	query, args := researchUploadDiagnosticsQuery(start, start.AddDate(0, 0, 7))
	rows, err := st.db.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, aux int
		var detail string
		if err := rows.Scan(&id, &parent, &aux, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, wanted := range []string{"idx_events_kind_ts (kind=? AND ts>? AND ts<?)", "idx_events_legacy_ts"} {
		if !strings.Contains(plan.String(), wanted) {
			t.Fatalf("missing %q; plan:\n%s", wanted, plan.String())
		}
	}
}
