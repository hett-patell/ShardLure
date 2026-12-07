package store

import (
	"strings"
	"testing"
	"time"
)

func TestResearchHourYieldCountsArchiveHashAtFirstRetainedArchive(t *testing.T) {
	st := newTestStore(t, "research-yield.db")
	ctx := t.Context()
	start := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	finish := start.Add(2 * time.Hour)
	for _, item := range []struct {
		key, id, origin string
		when            time.Time
	}{
		{"a", "1", "cowrie_file_download", start.Add(-time.Nanosecond)},
		{"a", "2", "cowrie_file_download", start.Add(time.Minute)},
		{"b", "3", "cowrie_file_download", start},
		{"b", "4", "cowrie_file_download", start.Add(time.Hour)},
		{"c", "5", "cowrie_file_download", start.Add(time.Hour)},
		{"d", "6", "cowrie_file_download", finish},
		{"e", "7", "quarantine_fetch", start.Add(time.Hour)},
	} {
		_, err := st.execWrite(`INSERT INTO artifacts (url,created_at,ts,sha256,local_path,size_bytes,origin,status)
VALUES(?,?,?,?,?,500,?,'fetched')`, "cowrie-event:"+item.id, captureTime(item.when), captureTime(item.when), strings.Repeat(item.key, 64), "/inert", item.origin)
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.ResearchHourYieldBetween(ctx, start, finish)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Start != start || rows[1].Start != start.Add(time.Hour) || rows[0].NewArchiveHashes != 1 || rows[1].NewArchiveHashes != 1 {
		t.Fatalf("new archive counts did not exclude older, duplicated, end-boundary, or other origin rows: %+v", rows)
	}
}
