package store

import (
	"context"
	"database/sql"
	"time"
)

// These expressions operate on the raw *connect* destination, not the tunnel target.
const portDigitsSQL = `CASE WHEN json_valid(raw) THEN trim(raw -> '$.dst_port', '"') END`
const validatedPortSQL = `CASE WHEN digits NOT GLOB '*[^0-9]*' AND CAST(digits AS INTEGER) BETWEEN 1 AND 65535 THEN CAST(digits AS INTEGER) END`

// SessionsPerPort counts the same connections as Sensor activity in [since, until).
// Only the raw connect record names the listener. The indexed dst_port field
// belongs to tunnel targets. Zero is the bucket for missing or conflicting ports.
func (s *Store) SessionsPerPort(ctx context.Context, since, until time.Time) (map[int]int, error) {
	// Prefer the kind/time index over a scan of every event from this source.
	// -> retains JSON booleans as true/false rather than coercing true to port 1.
	starts, args := globalEventTimeBranches("session_id, "+portDigitsSQL+" AS digits",
		&since, "kind='connect' AND +"+cowrieActivityScope, nil)
	rows, err := s.db.QueryContext(ctx, `WITH starts AS (`+starts+`),
		ports AS (
			SELECT session_id, `+validatedPortSQL+` AS port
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

// PortBehaviorCounts are distinct connected Cowrie session IDs, not events.
// All flags overlap. Shell means a typed shell request, not an exec command.
// ArchivedSFTP means normally closed, nonempty, hash-matched captured bytes;
// SFTP does not report the sender's intended file length.
type PortBehaviorCounts struct {
	Connected, Login, Shell, ArchivedSFTP int
}

// First matching close, never a close from an unrelated peer or from before
// connect. At equal timestamps the ledger cannot order marks relative to the
// close, so include them; the caller still enforces the exclusive window end.
const peerLifetimeEndSQL = `COALESCE((SELECT MIN(r.ts) FROM research_sensor_evidence r
 WHERE r.session_id=c.session_id AND r.src_ip=c.ip AND r.kind='close' AND r.ts>=c.first AND r.ts<@end),@end)`

// SessionBehaviorPerPort retains the Sensor activity connection cohort. Only
// attribute markers to a connected session AND peer, within its recorded life.
// A job alone, an unlinked directory receipt or an expected digest are not
// event-matched archived bytes. Read the whole comparison in one snapshot.
func (s *Store) SessionBehaviorPerPort(ctx context.Context, since, until time.Time) (map[int]PortBehaviorCounts, error) {
	query, args := sessionBehaviorPerPortQuery(since, until)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[int]PortBehaviorCounts)
	for rows.Next() {
		var port int
		var c PortBehaviorCounts
		if err := rows.Scan(&port, &c.Connected, &c.Login, &c.Shell, &c.ArchivedSFTP); err != nil {
			return nil, err
		}
		counts[port] = c
	}
	return counts, rows.Err()
}

func sessionBehaviorPerPortQuery(since, until time.Time) (string, []any) {
	starts, args := globalEventTimeBranches("session_id,COALESCE(src_ip,'') AS ip,"+portDigitsSQL+" AS digits",
		&since, "kind='connect' AND +"+cowrieActivityScope, nil)
	args = append(args, sql.Named("end", formatFixedUTC(until)))
	exact := researchEventExactTS("e")
	return `WITH candidates AS (
	  SELECT session_id,ip,MIN(exact_ts) AS first,MIN(` + validatedPortSQL + `) AS lo,MAX(` + validatedPortSQL + `) AS hi
	  FROM (` + starts + `) WHERE exact_ts<@end GROUP BY session_id,ip
	), life AS MATERIALIZED (
	  SELECT c.*, ` + peerLifetimeEndSQL + ` AS last FROM candidates c
	), peer AS (
	  SELECT l.session_id,l.lo,l.hi,
	    MAX(CASE WHEN e.kind IN ('accepted',` + funnelAuthKinds + `) THEN 1 ELSE 0 END) AS login,
	    EXISTS(SELECT 1 FROM research_sensor_evidence r
	      WHERE r.session_id=l.session_id AND r.src_ip=l.ip AND r.kind='request' AND r.value='shell'
	        AND r.ts>=l.first AND r.ts<=l.last AND r.ts<@end) AS shell,
	    MAX(CASE WHEN (` + sftpCloseReasonSQL + `)='closed' THEN EXISTS(
	      SELECT 1 FROM capture_file_jobs j JOIN artifacts a ON a.url='cowrie-event:'||e.id AND a.fetch_epoch=0
	      WHERE j.event_id=e.id AND ` + matchedCowrieEventReceipt + `) ELSE 0 END) AS archived
	  FROM life l LEFT JOIN events e INDEXED BY idx_events_session
	    ON l.ip<>'' AND e.source='cowrie' AND e.session_id=l.session_id AND e.src_ip=l.ip AND e.actor_id<>''
	      AND e.kind IN ('accepted','file_upload',` + funnelAuthKinds + `)
	      AND ` + exact + `>=l.first AND ` + exact + `<=l.last AND ` + exact + `<@end
	  GROUP BY l.session_id,l.ip
	), sessions AS (
	  SELECT CASE WHEN MIN(lo)=MAX(hi) THEN MIN(lo) ELSE 0 END AS listener,
	    MAX(login) AS login,MAX(shell) AS shell,MAX(archived) AS archived
	  FROM peer GROUP BY session_id
	)
	SELECT listener,COUNT(*),SUM(login),SUM(shell),SUM(archived)
	FROM sessions GROUP BY listener`, args
}
