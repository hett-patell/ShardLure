package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestResearchArchiveSamplesClassifyOnlyLinkedWindow(t *testing.T) {
	st := newTestStore(t, "research-archive.db")
	start := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	for _, item := range []struct {
		key, raw string
		when     time.Time
	}{
		{"a", funnelNetworkRaw, start.Add(-time.Nanosecond)},
		{"a", funnelRedirectRaw, start},
		{"b", funnelNetworkRaw, start},
		{"a", funnelStdinRaw, end.Add(-time.Nanosecond)},
		{"a", funnelNetworkRaw, end},
	} {
		id := funnelFileActivity(t, st, start, "same", item.raw)
		_, err := st.execWrite(`INSERT INTO artifacts (url,created_at,ts,sha256,local_path,size_bytes,origin,status)
VALUES(?,?,?,?,?,500,'cowrie_file_download','fetched')`, fmt.Sprintf("cowrie-event:%d", id), captureTime(item.when), captureTime(start), strings.Repeat(item.key, 64), "/inert")
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.ResearchArchiveSamples(t.Context(), start, end, 1)
	if err != nil {
		t.Fatal(err)
	}
	want := PayloadTransferDirection{Redirects: 1, Stdin: 1}
	if len(rows) != 1 || rows[0].SHA256 != strings.Repeat("a", 64) || rows[0].Direction != want || !rows[0].Archived.Equal(end.Add(-time.Nanosecond)) {
		t.Fatalf("newest sample must include both in-window local writes only: %+v", rows)
	}
}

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
