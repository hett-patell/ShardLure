package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// Recent (windowed) attack rates per actor.
//
// # WHY THESE EXIST
//
// models.Actor.AttemptsPerHour is a LIFETIME average: EventCount divided by the
// whole FirstSeen..LastSeen span. That is the wrong quantity for anything that
// claims to describe how hard an actor is hitting right now, because a long-
// lived actor's active burst is averaged against however many weeks it spent
// idle. Measured on a 39-day-old deployment, comparing the stored value against
// the same actors' true 24h rate:
//
//	91.92.42.227     stored 316.7/h   actual 661.4/h   understated 2.1x
//	47.77.182.54     stored   2.2/h   actual   7.6/h   understated 3.5x
//	57.128.225.99    stored 167.4/h   actual 107.3/h   overstated  1.6x
//
// So it both hides escalation and flatters actors that have calmed down, and the
// Brute-Force Radar - which advertises "most aggressive" - was ranking and
// displaying that number.
//
// The rate is computed from events at READ time rather than being tracked at
// ingest, deliberately: events are the source of truth, so there is no new
// column, no migration, and no stale value to re-derive. It costs one indexed
// GROUP BY over the window.
//
// ProbeScore deliberately still uses the lifetime average. Its rate tiers are
// coarse (20/60/120 per hour) and measurement showed only 3 of 245 currently
// active actors change tier under a windowed rate - all three overstated - which
// does not justify tracking new per-actor state through ingest and the live
// collector's eviction/rehydration path.
const RecentRateWindow = 24 * time.Hour

// ReportPoolMaxAge is the maximum age of direct evidence for reporting.
const ReportPoolMaxAge = 7 * 24 * time.Hour

const reportIPLimit = 1000

// ActorRate pairs an actor with its rate over a bounded window. It is a distinct
// type rather than an Actor with AttemptsPerHour overwritten, so a caller can
// never mistake the windowed figure for the stored lifetime one.
type ActorRate struct {
	Actor models.Actor
	// PerHour is events in the window divided by the window length in hours.
	PerHour float64
	// Events is the raw count in the window, for callers that want to say how
	// much evidence the rate rests on.
	Events int
}

// RecentRatesByActor returns events-per-hour for every actor with activity in
// the window, in ONE query. Actors absent from the map had no events: that is
// meaningfully different from a rate of zero and callers decide what to do.
func (s *Store) RecentRatesByActor(since time.Time) (map[string]float64, error) {
	hours := time.Since(since).Hours()
	if hours <= 0 {
		hours = RecentRateWindow.Hours()
	}
	counts, err := s.recentEventCountsByActor(context.Background(), since)
	if err != nil {
		return nil, err
	}
	out := make(map[string]float64, len(counts))
	for id, n := range counts {
		out[id] = float64(n) / hours
	}
	return out, nil
}

// recentActorCountsQuery counts events per actor over exactly the window
// IterateEventsSinceContext walks: the same two exact-time branches (migrated
// rows through the ts index, pre-v20 rows parsed by shardlure_event_time through
// the pinned partial legacy index), so an offset legacy timestamp lands on the
// same side of `since` as it did before. Only actor_id leaves each branch.
//
// The actor filter sits outside the branches on purpose: pushed inside, a
// non-empty actor_id range lets the planner pick idx_events_actor_ts and walk every
// actor's whole history instead of the window.
func recentActorCountsQuery(since time.Time) (string, []any) {
	window, args := eventTimeBranches("actor_id", &since, "", nil)
	return "SELECT actor_id, COUNT(*) FROM (" + window + ") WHERE actor_id<>'' GROUP BY actor_id", args
}

// recentEventCountsByActor is one GROUP BY. It used to stream and decode every
// event of the window into a models.Event just to bump a map counter: 1.65 s of
// a 60 s ARM CPU profile with the dashboard polled every 10 s, and ~20
// allocations per event. A malformed legacy timestamp still fails the query,
// exactly as it failed the iterator.
func (s *Store) recentEventCountsByActor(ctx context.Context, since time.Time) (map[string]int, error) {
	query, args := recentActorCountsQuery(since)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		counts[id] = n
	}
	return counts, rows.Err()
}

// RecentEventCountsByActor is the per-actor event count over the window, the
// raw material of both RecentRatesByActor and TopActorRatesFromCounts. The web
// layer caches it once and derives both, so a poll does not count the window
// twice.
func (s *Store) RecentEventCountsByActor(ctx context.Context, since time.Time) (map[string]int, error) {
	return s.recentEventCountsByActor(ctx, since)
}

// TopActorsByRecentRate ranks actors by how hard they are hitting IN THE WINDOW,
// which is what the Brute-Force Radar claims to show.
//
// It replaces ORDER BY attempts_per_hour, which ordered by lifetime average: an
// actor mid-escalation sorted below one that was briefly loud a month ago.
func (s *Store) TopActorsByRecentRate(since time.Time, limit int) ([]ActorRate, error) {
	hours := time.Since(since).Hours()
	if hours <= 0 {
		hours = RecentRateWindow.Hours()
	}
	counts, err := s.recentEventCountsByActor(context.Background(), since)
	if err != nil {
		return nil, err
	}
	return s.TopActorRatesFromCounts(counts, hours, limit)
}

// TopActorRatesFromCounts ranks already-counted actors (highest count first,
// ties by ID) and loads the top `limit` by primary key. hours is the window
// length the counts cover.
func (s *Store) TopActorRatesFromCounts(counts map[string]int, hours float64, limit int) ([]ActorRate, error) {
	if limit <= 0 {
		limit = 8
	}
	if hours <= 0 {
		hours = RecentRateWindow.Hours()
	}
	type hit struct {
		id string
		n  int
	}
	hits := make([]hit, 0, len(counts))
	for id, n := range counts {
		hits = append(hits, hit{id: id, n: n})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].n != hits[j].n {
			return hits[i].n > hits[j].n
		}
		return hits[i].id < hits[j].id
	})

	out := make([]ActorRate, 0, limit)
	for _, h := range hits {
		if len(out) >= limit {
			break
		}
		a, err := s.GetActor(h.id)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && a == nil) {
			// An actor row can legitimately be missing: purge removes actors
			// whose events aged out while a concurrent window still counted
			// them. Skip rather than fail the whole radar.
			continue
		}
		if err != nil {
			// Any other error is the store failing, not a missing actor.
			// Treating it as "missing" walked one point read per counted
			// actor (thousands on prod) on every /api/intel poll and then
			// returned an empty radar with no error (store-reads audit
			// Minor 1).
			return nil, err
		}
		out = append(out, ActorRate{Actor: *a, PerHour: float64(h.n) / hours, Events: h.n})
	}
	return out, nil
}

// PrimaryIPLastSeen returns actor_id → the last time the actor's PRIMARY IP was
// seen, for every actor, in one indexed join.
//
// This is NOT actors.last_seen. A HASSH-clustered actor's last_seen is the max
// across every IP in the cluster, but an AbuseIPDB report names ONE address:
// primary_ip. Feeding the cluster max into the staleness gate let a fresh
// cluster-mate vouch for a dormant address — measured live, a 22-IP actor whose
// newest member was 4 days old kept offering a primary IP silent for 17.7 days,
// which is exactly the wrongful-report class the gate exists to stop. The gate
// (abuseipdb.Vet) is correct; this supplies the observation that actually
// describes the IP being reported.
//
// Source is actor_ips.last_seen rather than MAX(events.ts) deliberately: it is
// maintained in the same transaction as the actor row on every ingest path, it
// is a primary-key lookup instead of an events scan, and it survives retention
// purges that age the underlying events out (an IP whose events were purged is
// old, and this still says so honestly instead of losing the answer).
//
// An actor absent from the map has no actor_ips row for its primary IP. Callers
// must treat that as time.Time{}, which Vet hard-rejects — the failure mode of
// missing data is a refused report, never a wrongful one.
func (s *Store) PrimaryIPLastSeen() (map[string]time.Time, error) {
	rows, err := s.db.Query(`
		SELECT a.id, ai.last_seen
		FROM actors a
		JOIN actor_ips ai ON ai.actor_id = a.id AND ai.ip = a.primary_ip
		WHERE a.primary_ip <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]time.Time)
	for rows.Next() {
		var id, ts string
		if err := rows.Scan(&id, &ts); err != nil {
			return nil, err
		}
		parsed, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, fmt.Errorf("actor %s primary ip last_seen: %w", id, err)
		}
		out[id] = parsed
	}
	return out, rows.Err()
}

// ReportingIPs selects actual addresses, not cluster representatives. A quiet
// primary must neither hide nor vouch for its active cluster-mate. Rank recent
// volume first, then seven-day volume so a paused source remains discoverable.
func (s *Store) ReportingIPs(ctx context.Context, now time.Time, limit int) ([]string, error) {
	if limit <= 0 || limit > reportIPLimit {
		limit = reportIPLimit
	}
	since := now.Add(-ReportPoolMaxAge)
	window, args := globalEventTimeBranches("src_ip,actor_id,source", &since, "", nil)
	rows, err := s.db.QueryContext(ctx, `SELECT src_ip FROM (`+window+`)
WHERE exact_ts<=? AND actor_id<>'' AND src_ip<>'' AND source IN ('journal','cowrie')
GROUP BY src_ip ORDER BY SUM(exact_ts>=?) DESC, COUNT(*) DESC, src_ip LIMIT ?`,
		append(args, formatFixedUTC(now), formatFixedUTC(now.Add(-RecentRateWindow)), limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, rows.Err()
}
