package store

import (
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestPayloadActivityLegacyBoundaryAndTies(t *testing.T) {
	s := newTestStore(t, "activity.db")
	start := time.Date(2026, 11, 15, 17, 3, 27, 17, time.UTC)
	end := start.Add(time.Hour)
	for _, row := range []struct {
		at      time.Time
		session string
		legacy  bool
	}{
		{start.Add(-time.Nanosecond), "too-early", true}, {start, "legacy", true},
		{start, "tied", false}, {end.Add(-time.Nanosecond), "last", false}, {end, "too-late", false},
	} {
		id := researchOutcomeEvent(t, s, row.at, models.KindFileUp, row.session)
		if row.legacy {
			makeResearchLegacy(t, s, id, row.at)
		}
	}
	got, err := s.PayloadActivity(t.Context(), start, end, "uploads", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].SessionID != "last" || got[1].SessionID != "tied" || got[2].SessionID != "legacy" || !got[2].TS.Equal(start) {
		t.Fatalf("native/legacy page: %+v", got)
	}
}

func TestPayloadActivitySkipsUnrelatedSignalHistory(t *testing.T) {
	s := newTestStore(t, "activity.db")
	if err := s.ensureFileCaptureTable(); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureArtifactsTable(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, tc := range []struct{ scope, unrelated string }{
		{"uploads", "artifacts USING INDEX idx_artifacts_capture_due"},
		{"downloads", "artifacts USING INDEX idx_artifacts_capture_due"},
		{"local", "artifacts USING INDEX idx_artifacts_capture_due"},
		{"quarantine", "idx_events_kind"},
	} {
		q, args, err := payloadActivityQuery(now.Add(-time.Hour), now, tc.scope, 10)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := s.db.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var a, b, c int
			var detail string
			if err := rows.Scan(&a, &b, &c, &detail); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(detail, tc.unrelated) {
				t.Errorf("%s: unexpected history access: %s", tc.scope, detail)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
}
