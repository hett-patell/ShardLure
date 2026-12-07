package store

import (
	"context"
	"slices"
	"time"
)

const (
	ActivityBaselineDays    = 7
	ActivityBaselineMinDays = 3
)

// CowrieActivity counts distinct sessions with each signal, independently.
// A session may contribute to several columns, even if its connect event was
// outside the window. Download and tunnel events include attempts.
type CowrieActivity struct {
	Connected int `json:"connected"`
	Accepted  int `json:"accepted"`
	Commands  int `json:"commands"`
	Upload    int `json:"upload"`
	Download  int `json:"download"`
	Tunnel    int `json:"tunnel"`
}

type WindowActivity struct {
	Since, Until    time.Time
	Cowrie          CowrieActivity
	JournalAccepted int // persisted host SSH acceptance events, not decoy sessions
}

// Cowrie ingestion leaves actor_id blank for configured admins and events it
// cannot attribute. Keep the same eligibility rules in both windows.
const cowrieActivityScope = "source='cowrie' AND actor_id<>'' AND session_id<>''"

// WindowActivityBetween aggregates signals over [since, until) in one snapshot
// without loading event bodies.
func (s *Store) WindowActivityBetween(since, until time.Time) (WindowActivity, error) {
	out := WindowActivity{Since: since, Until: until}
	predicate := "(" + cowrieActivityScope + " AND kind IN ('connect','accepted','command','file_upload','file_download','tunnel'))" +
		" OR (source='journal' AND kind='accepted')"
	window, args := globalEventTimeBranches("source,kind,session_id", &since, predicate, nil)
	row := s.db.QueryRow("SELECT "+`
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='connect'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='accepted'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='command'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='file_upload'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='file_download'),
		COUNT(DISTINCT session_id) FILTER (WHERE source='cowrie' AND kind='tunnel'),
		COUNT(*) FILTER (WHERE source='journal')
		FROM (`+window+`) WHERE exact_ts<?`, append(args, formatFixedUTC(until))...)
	err := row.Scan(&out.Cowrie.Connected, &out.Cowrie.Accepted, &out.Cowrie.Commands,
		&out.Cowrie.Upload, &out.Cowrie.Download, &out.Cowrie.Tunnel, &out.JournalAccepted)
	return out, err
}

// ActivityBaseline covers completed UTC days and compares only days with at
// least one eligible Cowrie connect. Days without observations do not measure
// uptime and are not treated as zero-volume days.
type ActivityBaseline struct {
	Start, End      time.Time
	ObservedDays    int
	MedianConnected *float64
}

// ActivityBaselineEnd is the final UTC midnight at or before the live
// window's start. It is also the cache key for the baseline.
func ActivityBaselineEnd(since time.Time) time.Time {
	return since.UTC().Truncate(24 * time.Hour)
}

func (s *Store) ReadActivityBaseline(ctx context.Context, end time.Time) (ActivityBaseline, error) {
	end = ActivityBaselineEnd(end)
	start := end.AddDate(0, 0, -ActivityBaselineDays)
	out := ActivityBaseline{Start: start, End: end}
	window, args := globalEventTimeBranches("session_id", &start, "kind='connect' AND "+cowrieActivityScope, nil)
	rows, err := s.db.QueryContext(ctx, `SELECT COUNT(DISTINCT session_id)
		FROM (`+window+`) WHERE exact_ts<? GROUP BY substr(exact_ts,1,10)`, append(args, formatFixedUTC(end))...)
	if err != nil {
		return out, err
	}
	defer rows.Close()

	var counts [ActivityBaselineDays]int
	for rows.Next() {
		if err := rows.Scan(&counts[out.ObservedDays]); err != nil {
			return out, err
		}
		out.ObservedDays++
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if n := out.ObservedDays; n >= ActivityBaselineMinDays {
		slices.Sort(counts[:n])
		median := (float64(counts[(n-1)/2]) + float64(counts[n/2])) / 2
		out.MedianConnected = &median
	}
	return out, nil
}
