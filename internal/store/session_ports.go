package store

import (
	"context"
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

// SessionBehaviorPerPort computes the connection cohort and all its flags in
// one DB snapshot. Compare evidence only on matching session AND source IP and
// at/after a connect inside the window. Orphan file/command rows don't add
// connections and historical captures are never inferred from nearby events.
func (s *Store) SessionBehaviorPerPort(ctx context.Context, since, until time.Time) (map[int]PortBehaviorCounts, error) {
	events, args := globalEventTimeBranches("id,session_id,src_ip,kind,CASE WHEN kind IN ('connect','file_upload') THEN raw END AS raw",
		&since, "kind IN ('connect','accepted','file_upload',"+funnelAuthKinds+") AND +"+cowrieActivityScope, nil)
	end := formatFixedUTC(until)
	rows, err := s.db.QueryContext(ctx, `WITH marks AS (
	  SELECT session_id,src_ip,exact_ts,kind,
	    CASE WHEN kind='connect' THEN `+portDigitsSQL+` END AS digits,
	    CASE WHEN kind='file_upload' THEN EXISTS (
	      SELECT 1 FROM capture_file_jobs j WHERE j.event_id=e.id AND j.state='archived'
	        AND j.result_size>0 AND j.result_path<>'' AND length(j.expected_sha256)=64
	        AND j.expected_sha256 NOT GLOB '*[^0-9a-f]*' AND j.result_sha256=j.expected_sha256
	        AND (`+sftpCloseReasonSQL+`)='closed') ELSE 0 END AS archive
	  FROM (`+events+`) e WHERE exact_ts<?
	  UNION ALL
	  SELECT session_id,src_ip,ts,'shell',NULL,0 FROM research_sensor_evidence
	    WHERE ts>=? AND ts<? AND kind='request' AND value='shell'
	), peer AS (
	  SELECT session_id, MIN(`+validatedPortSQL+`) AS lo, MAX(`+validatedPortSQL+`) AS hi,
	    MIN(CASE WHEN kind='connect' THEN exact_ts END) AS first,
	    MAX(CASE WHEN kind IN ('accepted',`+funnelAuthKinds+`) THEN exact_ts END) AS login,
	    MAX(CASE WHEN kind='shell' THEN exact_ts END) AS shell,
	    MAX(CASE WHEN archive=1 THEN exact_ts END) AS archived
	  FROM marks GROUP BY session_id,src_ip HAVING first IS NOT NULL
	), sessions AS (
	  SELECT CASE WHEN MIN(lo)=MAX(hi) THEN MIN(lo) ELSE 0 END AS listener,
	    MAX(COALESCE(login>=first,0)) AS login, MAX(COALESCE(shell>=first,0)) AS shell,
	    MAX(COALESCE(archived>=first,0)) AS archived
	  FROM peer GROUP BY session_id
	)
	SELECT listener,COUNT(*),SUM(login),SUM(shell),SUM(archived)
	FROM sessions GROUP BY listener`, append(args, end, formatFixedUTC(since), end)...)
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
