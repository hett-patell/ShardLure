package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestSensorActivityWindowCountsDistinctSessions(t *testing.T) {
	st := newTestStore(t, "activity.db")
	since := time.Date(2026, 9, 21, 10, 0, 0, 0, time.UTC)
	until := since.Add(24 * time.Hour)
	insert := func(at time.Time, source models.Source, kind models.EventKind, session, actor string) {
		t.Helper()
		if err := st.InsertEvent(&models.Event{TS: at, Source: source, Kind: kind,
			SessionID: session, ActorID: actor, SrcIP: "192.0.2.1"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []models.EventKind{
		models.KindConnect, models.KindAccepted, models.KindCommand, models.KindFileUp, models.KindFileDown, models.KindTunnel,
	} {
		insert(since, models.SourceCowrie, kind, "decoy", "cowrie:ip")
		insert(since.Add(time.Second), models.SourceCowrie, kind, "decoy", "cowrie:rekeyed")
		insert(since, models.SourceCowrie, kind, "admin", "")
		insert(since, models.SourceCowrie, kind, "", "cowrie:ip")
		insert(since.Add(-time.Nanosecond), models.SourceCowrie, kind, "past", "cowrie:ip")
		insert(until, models.SourceCowrie, kind, "future", "cowrie:ip")
	}
	// A command signal does not require that this session connected in-window.
	insert(until.Add(-time.Nanosecond), models.SourceCowrie, models.KindCommand, "other", "cowrie:ip")
	insert(since, models.SourceCowrie, models.KindClientVersion, "banner-only", "cowrie:ip")
	insert(since, models.SourceJournal, models.KindAccepted, "host", "")
	insert(since.Add(time.Second), models.SourceJournal, models.KindAccepted, "host", "")
	insert(since, models.SourceJournal, models.KindConnect, "host", "journal:ip")
	insert(since, models.SourceJournal, models.KindCommand, "host", "journal:ip")
	insert(since, models.SourceJournal, models.KindFailedPass, "host", "journal:ip")
	insert(until, models.SourceJournal, models.KindAccepted, "host", "")
	insert(since, models.Source("other"), models.KindAccepted, "other", "other:ip")

	got, err := st.WindowActivityBetween(since, until)
	want := WindowActivity{Since: since, Until: until, JournalAccepted: 2,
		Cowrie: CowrieActivity{Connected: 1, Accepted: 1, Commands: 2, Upload: 1, Download: 1, Tunnel: 1}}
	if err != nil || got != want {
		t.Fatalf("activity = %+v, %v; want %+v", got, err, want)
	}
}

func TestSensorActivityBaselineUsesCompletedUTCDays(t *testing.T) {
	st := newTestStore(t, "activity-baseline.db")
	now := time.Date(2026, 9, 21, 23, 30, 0, 0, time.FixedZone("fixture", -3*60*60))
	end := ActivityBaselineEnd(now.Add(-24 * time.Hour))
	if want := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC); end != want {
		t.Fatalf("baseline end = %v, want %v", end, want)
	}
	start := end.AddDate(0, 0, -7)
	for _, fixture := range []struct{ day, count int }{{0, 1}, {1, 4}, {3, 2}, {6, 3}} {
		for i := range fixture.count {
			at := start.AddDate(0, 0, fixture.day).Format(time.RFC3339)
			aggregateTimeEvent(t, st, at, true, models.KindConnect, func(e *models.Event) {
				e.SessionID = fmt.Sprintf("session-%d", i)
			})
		}
	}
	// The same connection appears in legacy data with a different offset,
	// crossing the displayed day boundary. It must not change that day's total.
	aggregateTimeEvent(t, st, "2026-09-13T21:00:00-03:00", false, models.KindConnect, func(e *models.Event) {
		e.SessionID = "session-0"
	})
	aggregateTimeEvent(t, st, "2026-09-14T00:59:59.999999999+01:00", false, models.KindConnect, nil)
	aggregateTimeEvent(t, st, "2026-09-20T21:00:00-03:00", false, models.KindConnect, nil)
	aggregateTimeEvent(t, st, "2026-09-21T02:00:00Z", true, models.KindConnect, nil)
	aggregateTimeEvent(t, st, "2026-09-16T00:00:00Z", true, models.KindConnect, func(e *models.Event) {
		e.Source = models.SourceJournal
	})
	aggregateTimeEvent(t, st, "2026-09-16T01:00:00Z", true, models.KindAccepted, func(e *models.Event) {
		e.Source = models.SourceJournal
	})
	aggregateTimeEvent(t, st, "2026-09-18T00:00:00Z", true, models.KindCommand, nil)
	aggregateTimeEvent(t, st, "2026-09-19T00:00:00Z", true, models.KindConnect, func(e *models.Event) {
		e.ActorID = ""
	})

	got, err := st.ReadActivityBaseline(t.Context(), end)
	if err != nil || got.Start != start || got.End != end || got.ObservedDays != 4 ||
		got.MedianConnected == nil || *got.MedianConnected != 2.5 {
		t.Fatalf("baseline = %+v, %v; want 4 observed days with median 2.5", got, err)
	}

	// Reaching midnight rolls the completed-day key without overlapping live data.
	if got := ActivityBaselineEnd(end.Add(-time.Nanosecond)); got != end.AddDate(0, 0, -1) {
		t.Errorf("just before midnight: baseline end = %v", got)
	}
	if got := ActivityBaselineEnd(end); got != end {
		t.Errorf("at midnight: baseline end = %v", got)
	}
}

func TestSensorActivityEmptyAndSparseHistory(t *testing.T) {
	st := newTestStore(t, "activity-empty.db")
	since := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)
	until := since.Add(24 * time.Hour)
	got, err := st.WindowActivityBetween(since, until)
	if err != nil || got != (WindowActivity{Since: since, Until: until}) {
		t.Fatalf("empty window = %+v, %v", got, err)
	}
	for day := 0; day <= 3; day++ {
		if day > 0 {
			at := since.AddDate(0, 0, -day).Format(time.RFC3339)
			aggregateTimeEvent(t, st, at, true, models.KindConnect, nil)
		}
		baseline, err := st.ReadActivityBaseline(t.Context(), since)
		if err != nil || baseline.ObservedDays != day {
			t.Fatalf("baseline = %+v, %v; want %d observed days", baseline, err, day)
		}
		if day < 3 && baseline.MedianConnected != nil || day == 3 && (baseline.MedianConnected == nil || *baseline.MedianConnected != 1) {
			t.Errorf("%d observed days: wrong median availability or value: %v", day, baseline.MedianConnected)
		}
	}
}
