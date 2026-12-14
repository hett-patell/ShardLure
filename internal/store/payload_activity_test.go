package store

import (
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
