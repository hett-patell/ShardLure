package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestReportingIPsHonorsCancellation(t *testing.T) {
	st := newTestStore(t, "pool_cancel.db")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := st.ReportingIPs(ctx, time.Now(), 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ReportingIPs with cancelled context: %v, want context.Canceled", err)
	}
}

func TestRecentRateQueriesUseExactMixedTimestampInstants(t *testing.T) {
	st := newTestStore(t, "rates_mixed_time.db")
	since := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Second)
	recentID, oldID := "journal:192.0.2.1", "journal:192.0.2.2"
	recentText := since.Add(time.Minute).In(time.FixedZone("minus-14", -14*60*60)).Format(time.RFC3339Nano)
	oldText := since.Add(-time.Minute).In(time.FixedZone("plus-14", 14*60*60)).Format(time.RFC3339Nano)
	for _, row := range []struct{ ts, id string }{{recentText, recentID}, {oldText, oldID}} {
		if _, err := st.db.Exec(`INSERT INTO events(ts,source,kind,actor_id,src_ip) VALUES(?,?,?,?,?)`,
			row.ts, models.SourceJournal, models.KindFailedPass, row.id, strings.TrimPrefix(row.id, "journal:")); err != nil {
			t.Fatal(err)
		}
	}
	for _, actor := range []*models.Actor{
		{ID: recentID, Source: models.SourceJournal, FirstSeen: since, LastSeen: since.Add(time.Minute), EventCount: 1},
		{ID: oldID, Source: models.SourceJournal, FirstSeen: since.Add(-8 * 24 * time.Hour), LastSeen: since.Add(-8 * 24 * time.Hour), EventCount: 1},
	} {
		if err := st.UpsertActor(actor); err != nil {
			t.Fatal(err)
		}
	}

	rates, err := st.RecentRatesByActor(since)
	if err != nil {
		t.Fatal(err)
	}
	if rates[recentID] <= 0 {
		t.Fatalf("recent offset actor missing from rates: %v", rates)
	}
	if _, ok := rates[oldID]; ok {
		t.Fatalf("old offset actor included in rates: %v", rates)
	}
	top, err := st.TopActorsByRecentRate(since, 8)
	if err != nil || len(top) != 1 || top[0].Actor.ID != recentID {
		t.Fatalf("top=%+v err=%v, want only %s", top, err, recentID)
	}
	pool, err := st.ReportingIPs(context.Background(), since.Add(RecentRateWindow), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 1 || pool[0] != "192.0.2.1" {
		t.Fatalf("reporting pool=%+v, want only %s", pool, recentID)
	}
}

func TestPrimaryIPLastSeenRejectsMalformedTime(t *testing.T) {
	st := newTestStore(t, "primary_ip_bad_time.db")
	now := time.Now().UTC()
	actor := &models.Actor{ID: "journal:bad-time", Source: models.SourceJournal, PrimaryIP: "8.8.8.8", FirstSeen: now, LastSeen: now}
	if err := st.UpsertActor(actor); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO actor_ips(actor_id,ip,first_seen,last_seen,count) VALUES(?,?,?,?,1)`,
		actor.ID, actor.PrimaryIP, formatFixedUTC(now), "not-a-time"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PrimaryIPLastSeen(); err == nil || !strings.Contains(err.Error(), actor.ID) {
		t.Fatalf("error=%v, want contextual malformed timestamp failure", err)
	}
}

func TestReportingIPsCapsDistinctTargetsAndPrioritizesRecentAtCap(t *testing.T) {
	st := newTestStore(t, "pool_cap.db")
	now := time.Now().UTC()
	events := make([]*models.Event, 0, reportIPLimit+3)
	for i := 0; i < reportIPLimit; i++ {
		ip := fmt.Sprintf("192.0.%d.%d", i/256, i%256)
		events = append(events, &models.Event{TS: now, Source: models.SourceCowrie, Kind: models.KindFailedPass,
			ActorID: "cowrie:one-shared-hassh", SrcIP: ip})
	}
	for _, ts := range []time.Time{now.Add(-48 * time.Hour), now.Add(-48 * time.Hour), now.Add(time.Minute)} {
		events = append(events, &models.Event{TS: ts, Source: models.SourceJournal, Kind: models.KindFailedPass,
			ActorID: "journal:paused", SrcIP: "203.0.113.9"})
	}
	if err := st.AppendEventsAndUpsertActorsAgg(events, nil); err != nil {
		t.Fatal(err)
	}
	ips, err := st.ReportingIPs(t.Context(), now, reportIPLimit+1)
	if err != nil || len(ips) != reportIPLimit {
		t.Fatalf("pool size=%d err=%v", len(ips), err)
	}
	for i, ip := range ips {
		if ip == "203.0.113.9" || (i > 0 && ips[i-1] >= ip) {
			t.Fatalf("non-recent, duplicate or out-of-order IP at %d: %s", i, ip)
		}
	}
}

// seedRateFixture builds two actors with the SAME lifetime event count but very
// different recent behaviour: `escalating` has been observed for weeks and is
// attacking now; `stale` was loud once, long ago, and has stopped. Their lifetime
// averages are similar, which is exactly why that metric cannot separate them.
//
// It also seeds `paused` (returned via pausedActorID, not the tuple, to leave the
// three existing callers untouched): a high lifetime-rate actor last seen 2 days
// ago, i.e. outside the 24h window but INSIDE ReportPoolMaxAge. It separates the
// two reasons an actor can be absent from the window — briefly quiet versus long
// dormant — which a fixture holding only `stale` (30 days) cannot do.
const pausedActorID = "journal:4.4.4.4"

func seedRateFixture(t *testing.T, st *Store) (escalating, moderate, stale string) {
	t.Helper()
	now := time.Now().UTC()
	escalating, moderate, stale = "journal:1.1.1.1", "journal:3.3.3.3", "journal:2.2.2.2"

	var evs []*models.Event
	// escalating: 60 events, ALL inside the last 24h
	for i := 0; i < 60; i++ {
		evs = append(evs, &models.Event{
			TS: now.Add(-time.Duration(i) * 20 * time.Minute), Source: models.SourceJournal,
			Kind: "failed_password", SrcIP: "1.1.1.1", ActorID: escalating,
		})
	}
	// moderate: also active in the window but at a LOWER volume, so ordering
	// within the window is actually exercised. Without a second in-window actor
	// an ORDER BY regression cannot be detected - verified by mutation.
	for i := 0; i < 20; i++ {
		evs = append(evs, &models.Event{
			TS: now.Add(-time.Duration(i) * 30 * time.Minute), Source: models.SourceJournal,
			Kind: "failed_password", SrcIP: "3.3.3.3", ActorID: moderate,
		})
	}
	// stale: 60 events, ALL ~30 days ago
	for i := 0; i < 60; i++ {
		evs = append(evs, &models.Event{
			TS:     now.Add(-30 * 24 * time.Hour).Add(-time.Duration(i) * 20 * time.Minute),
			Source: models.SourceJournal, Kind: "failed_password", SrcIP: "2.2.2.2", ActorID: stale,
		})
	}
	// paused: loud, but last seen 2 days ago — outside the 24h window, well
	// inside ReportPoolMaxAge. Still a legitimate report target.
	for i := 0; i < 60; i++ {
		evs = append(evs, &models.Event{
			TS:     now.Add(-48 * time.Hour).Add(-time.Duration(i) * 20 * time.Minute),
			Source: models.SourceJournal, Kind: "failed_password", SrcIP: "4.4.4.4", ActorID: pausedActorID,
		})
	}
	for _, e := range evs {
		if err := st.InsertEvent(e); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	for _, a := range []*models.Actor{
		{ID: escalating, Source: models.SourceJournal, PrimaryIP: "1.1.1.1", EventCount: 60,
			UniqueUsers: 5, AttemptsPerHour: 2.0, ProbeScore: 70, Playbook: "fast_dictionary_spray",
			FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now},
		{ID: moderate, Source: models.SourceJournal, PrimaryIP: "3.3.3.3", EventCount: 20,
			UniqueUsers: 4, AttemptsPerHour: 1.0, ProbeScore: 70, Playbook: "fast_dictionary_spray",
			FirstSeen: now.Add(-20 * 24 * time.Hour), LastSeen: now},
		{ID: stale, Source: models.SourceJournal, PrimaryIP: "2.2.2.2", EventCount: 60,
			UniqueUsers: 5, AttemptsPerHour: 900.0, ProbeScore: 70, Playbook: "fast_dictionary_spray",
			FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now.Add(-30 * 24 * time.Hour)},
		// Highest lifetime rate of all, so it heads the lifetime-ranked half and
		// its exclusion (or retention) is unambiguous.
		{ID: pausedActorID, Source: models.SourceJournal, PrimaryIP: "4.4.4.4", EventCount: 60,
			UniqueUsers: 5, AttemptsPerHour: 950.0, ProbeScore: 70, Playbook: "fast_dictionary_spray",
			FirstSeen: now.Add(-10 * 24 * time.Hour), LastSeen: now.Add(-48 * time.Hour)},
	} {
		if err := st.UpsertActor(a); err != nil {
			t.Fatalf("upsert actor: %v", err)
		}
	}
	return escalating, moderate, stale
}

// TestRecentRatesByActorSeesCurrentActivity is the core of the fix: the stored
// lifetime average says the stale actor is 450x more aggressive; the windowed
// rate says the opposite, which is the truth.
func TestRecentRatesByActorSeesCurrentActivity(t *testing.T) {
	st := newTestStore(t, "rates.db")
	esc, _, stale := seedRateFixture(t, st)

	rates, err := st.RecentRatesByActor(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatalf("RecentRatesByActor: %v", err)
	}
	if rates[esc] <= 0 {
		t.Errorf("actively attacking actor has recent rate %.2f, want > 0", rates[esc])
	}
	if _, ok := rates[stale]; ok {
		t.Errorf("actor with no events in the window appears in the map (%.2f); absent "+
			"and zero must stay distinguishable", rates[stale])
	}
	// The whole point: recent ranking must invert the lifetime ranking here.
	if rates[esc] <= rates[stale] {
		t.Errorf("recent rate ranks the stale actor at or above the active one (%.2f vs %.2f)",
			rates[stale], rates[esc])
	}
}

// TestTopActorsByRecentRateRanksByWindow pins the Brute-Force Radar fix: it must
// order by current activity, not by the stored lifetime average.
func TestTopActorsByRecentRateRanksByWindow(t *testing.T) {
	st := newTestStore(t, "toprate.db")
	esc, mod, stale := seedRateFixture(t, st)

	got, err := st.TopActorsByRecentRate(time.Now().Add(-24*time.Hour), 8)
	if err != nil {
		t.Fatalf("TopActorsByRecentRate: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("no actors ranked")
	}
	// Ordering inside the window must follow recent volume: 60 events beats 20.
	var idx = map[string]int{}
	for i, r := range got {
		idx[r.Actor.ID] = i
	}
	if pe, pm := idx[esc], idx[mod]; pe > pm {
		t.Errorf("higher-volume actor ranked below the lower-volume one (%d vs %d): "+
			"the radar is not ordering by recent activity", pe, pm)
	}
	if got[0].Actor.ID != esc {
		t.Errorf("top actor is %q, want the actively attacking %q (the stale actor has a "+
			"900/h LIFETIME average, which is what the old ORDER BY used)", got[0].Actor.ID, esc)
	}
	for _, r := range got {
		if r.Actor.ID == stale {
			t.Error("an actor with no events in the window appears in the radar")
		}
		if r.PerHour <= 0 {
			t.Errorf("%s ranked with a non-positive rate %.2f", r.Actor.ID, r.PerHour)
		}
		// The reported rate must be the WINDOWED one, not the stored column.
		if r.PerHour == r.Actor.AttemptsPerHour {
			t.Errorf("%s reports its stored lifetime average (%.2f) as the recent rate",
				r.Actor.ID, r.PerHour)
		}
	}
}
func TestReportingIPsIncludesPausedButNotDormant(t *testing.T) {
	st := newTestStore(t, "pool_window.db")
	esc, _, stale := seedRateFixture(t, st)
	ips, err := st.ReportingIPs(t.Context(), time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool)
	for _, ip := range ips {
		got["journal:"+ip] = true
	}
	if !got[esc] || !got[pausedActorID] || got[stale] {
		t.Fatalf("wrong active/paused/dormant coverage: %v", ips)
	}
}

// A missing actor row is skipped (retention can remove it while a cached
// window still counts it), but a store failure is an error, not "missing":
// swallowing it read every counted actor on each poll and returned an empty
// radar with no error (store-reads audit Minor 1).
func TestTopActorRatesFromCountsSkipsMissingSurfacesErrors(t *testing.T) {
	s := newTestStore(t, "rates-from-counts.db")
	now := time.Now().UTC()
	if err := s.UpsertActor(&models.Actor{ID: "cowrie:present", PrimaryIP: "198.51.100.7", FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{"cowrie:gone": 50, "cowrie:present": 10}
	got, err := s.TopActorRatesFromCounts(counts, 24, 8)
	if err != nil || len(got) != 1 || got[0].Actor.ID != "cowrie:present" || got[0].Events != 10 {
		t.Fatalf("rates = %+v, %v; want the present actor only", got, err)
	}
	s.Close()
	if got, err := s.TopActorRatesFromCounts(counts, 24, 8); err == nil {
		t.Fatalf("closed store: rates = %+v with no error; a store failure must surface", got)
	}
}
