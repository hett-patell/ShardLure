package store

import (
	"context"
	"time"
)

// SessionsPerPort counts the same connections as Sensor activity in [since, until).
// Only the raw connect record names the listener. The indexed dst_port field
// belongs to tunnel targets. Zero is the bucket for missing or conflicting ports.
func (s *Store) SessionsPerPort(ctx context.Context, since, until time.Time) (map[int]int, error) {
	// Prefer the kind/time index over a scan of every event from this source.
	// -> retains JSON booleans as true/false rather than coercing true to port 1.
	starts, args := globalEventTimeBranches(`session_id,
		CASE WHEN json_valid(raw) THEN trim(raw -> '$.dst_port', '"') END AS digits`,
		&since, "kind='connect' AND +"+cowrieActivityScope, nil)
	rows, err := s.db.QueryContext(ctx, `WITH starts AS (`+starts+`),
		ports AS (
			SELECT session_id, CASE WHEN digits NOT GLOB '*[^0-9]*'
				AND CAST(digits AS INTEGER) BETWEEN 1 AND 65535
				THEN CAST(digits AS INTEGER) END AS port
			FROM starts WHERE exact_ts < ?
		), sessions AS (
			SELECT CASE WHEN MIN(port) = MAX(port) THEN MIN(port) ELSE 0 END AS listener
			FROM ports GROUP BY session_id
		)
		SELECT listener, COUNT(*) FROM sessions GROUP BY listener`, append(args, formatFixedUTC(until))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[int]int)
	for rows.Next() {
		var port, n int
		if err := rows.Scan(&port, &n); err != nil {
			return nil, err
		}
		counts[port] = n
	}
	return counts, rows.Err()
}
