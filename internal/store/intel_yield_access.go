package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// IntelYieldAccess is aggregate-only. The denominator is distinct Cowrie
// session IDs whose first retained connect is inside the window; outcomes
// overlap. Journal sshd is excluded. Historical operator/test traffic is not
// independently identified.
type IntelYieldAccess struct {
	ConnectedSessions int64                    `json:"connected_sessions"`
	Ports             []IntelYieldPort         `json:"ports"`
	Coverage          IntelYieldCoverage       `json:"coverage"`
	ListenerHealth    IntelYieldListenerHealth `json:"listener_health"`
}

type IntelYieldPort struct {
	Port                          int   `json:"port"`              // 0: absent, invalid or conflicting destination
	ObservedUTCDays               int   `json:"observed_utc_days"` // UTC days with cohort starts, NOT listener uptime
	Connected                     int64 `json:"connected"`
	HandshakeOnly                 int64 `json:"handshake_only"` // no matched recorded action beyond connect/handshake
	PasswordAuth                  int64 `json:"password_auth"`  // an explicitly recorded password field, no password value selected
	KeyRejection                  int64 `json:"key_rejection"`
	Admitted                      int64 `json:"admitted"`
	ShellRequested                int64 `json:"shell_requested"`
	ExecRequested                 int64 `json:"exec_requested"`
	Command                       int64 `json:"command"`
	SFTPRequested                 int64 `json:"sftp_requested"`
	SCPObserved                   int64 `json:"scp_observed"` // distinct sessions, independent of the upload event ledger
	Forwarding                    int64 `json:"forwarding"`
	AdmittedUntyped               int64 `json:"admitted_untyped"` // no explicit shell/exec/SFTP request at/after admission
	AdmittedUntypedForwarding     int64 `json:"admitted_untyped_forwarding"`
	AdmittedUntypedCommand        int64 `json:"admitted_untyped_command"`
	AdmittedUntypedNoPostActivity int64 `json:"admitted_untyped_no_post_activity"` // no command, file/transfer, or forwarding observed after admission
}

// IntelYieldCoverage describes the Cowrie reader, NOT per-listener exposure.
// Missing, mixed-epoch, restarted and incomplete buckets cannot become quiet time.
type IntelYieldCoverage struct {
	SeriesAvailable bool `json:"series_available"`
	BucketSeconds   int  `json:"bucket_seconds"`
	ExpectedBuckets int  `json:"expected_buckets"`
	CoveredBuckets  int  `json:"covered_buckets"`
	GapBuckets      int  `json:"gap_buckets"`
	UnknownBuckets  int  `json:"unknown_buckets"`
}

func readIntelYieldCoverage(ctx context.Context, tx *sql.Tx, start, end time.Time) (IntelYieldCoverage, map[int64]listenerCollectorFence, error) {
	n := int(end.Sub(start) / ResearchCoverageBucket)
	c := IntelYieldCoverage{BucketSeconds: ResearchCoverageBucketSeconds, ExpectedBuckets: n, UnknownBuckets: n}
	// This older, optional table used to lack restart evidence. Do not call a
	// lazy creator/migration from a report, or treat an old layout as healthy.
	var usable bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='research_coverage' AND type='table')
AND EXISTS(SELECT 1 FROM pragma_table_info('research_coverage') WHERE name='restarts')`).Scan(&usable); err != nil || !usable {
		return c, nil, err
	}
	c.SeriesAvailable = true
	rows, err := tx.QueryContext(ctx, `SELECT bucket,samples,failures,first_at,last_at,max_gap,restarts,epoch,recorder FROM research_coverage
WHERE source='cowrie' AND bucket>=? AND bucket<? ORDER BY bucket`, start.Unix(), end.Unix())
	if err != nil {
		return c, nil, err
	}
	defer rows.Close()
	// One row per epoch per bucket. A boundary with multiple epochs cannot
	// prove uninterrupted collection even if both rows look complete.
	var prev int64
	var total int
	var complete, gap bool
	var epoch, recorder string
	covered := make(map[int64]listenerCollectorFence)
	add := func() {
		switch {
		case total > 0 && gap:
			c.GapBuckets++
			c.UnknownBuckets--
		case total == 1 && complete:
			c.CoveredBuckets++
			c.UnknownBuckets--
			if listenerHealthFenceValid(recorder) {
				covered[prev] = listenerCollectorFence{epoch, recorder}
			}
		}
	}
	for rows.Next() {
		var at, first, last, maxGap int64
		var p ResearchCoveragePoint
		var rowEpoch, rowRecorder string
		if err := rows.Scan(&at, &p.Samples, &p.Failures, &first, &last, &maxGap, &p.Restarts, &rowEpoch, &rowRecorder); err != nil {
			return c, nil, err
		}
		// An off-grid row proves no whole bucket.
		if at%ResearchCoverageBucketSeconds != 0 {
			continue
		}
		if at != prev {
			add()
			prev = at
			total = 0
			complete = false
			gap = false
		}
		epoch, recorder = rowEpoch, rowRecorder
		p.Bucket = time.Unix(at, 0).UTC()
		p.First = time.Unix(first, 0).UTC()
		p.Last = time.Unix(last, 0).UTC()
		total++
		complete = false
		if maxGap > 0 && maxGap <= int64(ResearchCoverageMaxSampleGap/time.Second) {
			p.MaxGap = time.Duration(maxGap) * time.Second
			complete = p.Complete()
		}
		gap = gap || p.Failures > 0
	}
	if err := rows.Err(); err != nil {
		return c, nil, err
	}
	add()
	return c, covered, nil
}

// Collapse a declared authentication marker inside SQLite. Password values and
// key fingerprints never enter the result. Older Cowrie imports marked every
// failure as failed_password: before accepting that classification, check the
// same two key markers as the Cowrie parser. A clipped/missing raw record still
// proves auth activity/admission, but not a specific authentication method.
const yieldAccessAuthSignal = `CASE
  WHEN e.kind='failed_publickey' THEN 'key_rejection'
  WHEN e.kind IN ('accepted','failed_password','invalid_user') AND json_valid(e.raw) THEN CASE
    WHEN json_type(e.raw,'$.fingerprint')='text' AND json_extract(e.raw,'$.fingerprint')<>''
     AND json_type(e.raw,'$.type')='text' AND json_extract(e.raw,'$.type')<>''
      THEN CASE WHEN e.kind='accepted' THEN 'accepted' ELSE 'key_rejection' END
    WHEN json_type(e.raw,'$.password')='text'
      THEN CASE WHEN e.kind='accepted' THEN 'accepted_password' ELSE 'password_auth' END
    ELSE e.kind END
  ELSE e.kind END`

func readIntelYieldAccess(ctx context.Context, tx *sql.Tx, start, end time.Time) (IntelYieldAccess, error) {
	a := IntelYieldAccess{Ports: []IntelYieldPort{}}
	var err error
	var covered map[int64]listenerCollectorFence
	if a.Coverage, covered, err = readIntelYieldCoverage(ctx, tx, start, end); err != nil {
		return a, err
	}
	var shared []int64
	if a.ListenerHealth, shared, err = readIntelYieldListenerHealth(ctx, tx, start, end, covered); err != nil {
		return a, err
	}
	// Encode only bounded internal epoch seconds, never free-form SQL or IDs.
	// The query floors whole seconds rather than rounding subsecond boundaries.
	// Do not borrow a port or start from conflicting/repeated connect records.
	var sharedArgs string
	if len(shared) > 0 {
		b, err := json.Marshal(shared)
		if err != nil {
			return a, err
		}
		sharedArgs = string(b)
	} else {
		sharedArgs = "[]"
	}
	query, args := intelYieldAccessQuery(start, end, sharedArgs)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	sharedCounts := make(map[int]int64)
	for rows.Next() {
		var p IntelYieldPort
		var sharedCount int64
		if err := rows.Scan(&p.Port, &p.ObservedUTCDays, &p.Connected, &p.HandshakeOnly, &p.PasswordAuth, &p.KeyRejection, &p.Admitted, &p.ShellRequested, &p.ExecRequested, &p.Command, &p.SFTPRequested, &p.SCPObserved, &p.Forwarding, &p.AdmittedUntyped, &p.AdmittedUntypedForwarding, &p.AdmittedUntypedCommand, &p.AdmittedUntypedNoPostActivity, &sharedCount); err != nil {
			return a, err
		}
		sharedCounts[p.Port] = sharedCount
		a.Ports = append(a.Ports, p)
		a.ConnectedSessions += p.Connected
	}
	if len(shared) > 0 {
		for i := range a.ListenerHealth.Ports {
			p := &a.ListenerHealth.Ports[i]
			n := sharedCounts[p.Port]
			p.SharedConnectedSessions = &n
		}
	}
	return a, rows.Err()
}

// Keep the bounded read shared by live and read-only callers; its plan is
// checked against actual SQLite indexes in the store tests.
func intelYieldAccessQuery(start, end time.Time, sharedArgs string) (string, []any) {
	starts, args := globalEventTimeBranches("session_id,COALESCE(src_ip,'') AS ip,"+portDigitsSQL+" AS digits", &start, "kind='connect' AND +source='cowrie' AND session_id<>''", nil)
	args = append([]any{sharedArgs}, args...)
	// A duplicate in this week cannot bring an older connection back into
	// either denominator. SQLite can seek by (source,session_id,ts) for each
	// candidate; do not aggregate all historical connections. Normally the
	// exact native cutoff skips even this session's in-window rows. Only a
	// nonempty legacy index needs RFC3339 offset leeway on the raw time.
	args = append(args,
		sql.Named("end", formatFixedUTC(end)),
		sql.Named("priorCeiling", activityRangePrefix(start.UTC().Add(24*time.Hour))),
		sql.Named("start", formatFixedUTC(start)),
	)
	exact := researchEventExactTS("e")
	// Use indexed lookups per eligible peer, not a time-only join that would
	// multiply requests by the number of connections in a busy week. Scope
	// by session AND peer to avoid importing orphan or colliding observations.
	// No event after the first exact matching close or outside [start,end)
	// contributes. At equal timestamps the ledger cannot order events.
	query := `WITH shared AS MATERIALIZED (SELECT value AS bucket FROM json_each(?)), candidates AS MATERIALIZED (
 SELECT session_id,ip,MIN(exact_ts) AS first,COUNT(*) AS connect_rows,MIN(` + validatedPortSQL + `) AS lo,MAX(` + validatedPortSQL + `) AS hi
 FROM (` + starts + `) WHERE exact_ts<@end GROUP BY session_id,ip
), life AS MATERIALIZED (
 SELECT c.*, ` + peerLifetimeEndSQL + ` AS last FROM candidates c
 WHERE NOT EXISTS (SELECT 1 FROM events prior INDEXED BY idx_events_session
   WHERE prior.source='cowrie' AND prior.session_id=c.session_id AND prior.kind='connect'
   AND prior.ts<CASE WHEN EXISTS(SELECT 1 FROM events INDEXED BY idx_events_legacy_ts WHERE ts_unix_ns IS NULL)
                     THEN @priorCeiling ELSE @start END
   AND ` + researchEventExactTS("prior") + `<@start)
), marks AS (
 SELECT e.session_id,l.ip,` + exact + ` AS t,` + yieldAccessAuthSignal + ` AS signal
 FROM life l CROSS JOIN events e INDEXED BY idx_events_session
 WHERE l.ip<>'' AND e.source='cowrie' AND e.session_id=l.session_id AND e.src_ip=l.ip
   AND e.kind NOT IN ('connect','client_version') AND ` + exact + `>=l.first AND ` + exact + `<=l.last AND ` + exact + `<@end
 UNION ALL
 SELECT r.session_id,l.ip,r.ts,r.kind||'_'||r.value
 FROM life l CROSS JOIN research_sensor_evidence r INDEXED BY idx_research_sensor_evidence_session_ts
 WHERE r.session_id=l.session_id AND r.src_ip=l.ip AND r.kind IN ('request','transfer')
   AND r.ts>=l.first AND r.ts<=l.last AND r.ts<@end
), signals AS (
 SELECT session_id,ip,
  MIN(CASE WHEN signal IN ('accepted','accepted_password') THEN t END) AS admission,
  MAX(signal IN ('accepted_password','password_auth')) AS password,
  MAX(signal='key_rejection') AS rejected_key,
  MAX(CASE WHEN signal='request_shell' THEN t END) AS shell,
  MAX(CASE WHEN signal='request_exec' THEN t END) AS exec,
  MAX(CASE WHEN signal='request_sftp' THEN t END) AS sftp,
  MAX(signal='transfer_scp') AS scp,
  MAX(CASE WHEN signal='command' THEN t END) AS command,
  MAX(CASE WHEN signal='tunnel' THEN t END) AS forwarding,
  MAX(CASE WHEN signal IN ('transfer_sftp','transfer_scp','file_upload','file_download') THEN t END) AS file
 FROM marks GROUP BY session_id,ip
), counted AS (
 SELECT l.session_id,CASE WHEN MIN(l.lo)=MAX(l.hi) THEN MIN(l.lo) ELSE 0 END AS port,
  substr(MIN(l.first),1,10) AS day,
  CASE WHEN EXISTS (SELECT 1 FROM shared) AND SUM(l.connect_rows)=1 THEN unixepoch(substr(MIN(l.first),1,19)||'Z') / 300 * 300 END AS start_bucket,MAX(s.session_id IS NOT NULL) AS active,
  MAX(COALESCE(password,0)) AS password, MAX(COALESCE(rejected_key,0)) AS rejected_key,
  MAX(admission IS NOT NULL) AS admitted,MAX(shell IS NOT NULL) AS shell,
  MAX(exec IS NOT NULL) AS exec,MAX(sftp IS NOT NULL) AS sftp,MAX(COALESCE(scp,0)) AS scp,
  MAX(command IS NOT NULL) AS command,MAX(forwarding IS NOT NULL) AS forwarding,
  MAX(COALESCE(shell>=admission,0) OR COALESCE(exec>=admission,0) OR COALESCE(sftp>=admission,0)) AS post_mode,
  MAX(COALESCE(command>=admission,0)) AS post_command,MAX(COALESCE(forwarding>=admission,0)) AS post_forwarding,
  MAX(COALESCE(file>=admission,0)) AS post_file
 FROM life l LEFT JOIN signals s ON s.session_id=l.session_id AND s.ip=l.ip GROUP BY l.session_id
)
SELECT port,COUNT(DISTINCT day),COUNT(*),SUM(NOT active),SUM(password),SUM(rejected_key),SUM(admitted),
 SUM(shell),SUM(exec),SUM(command),SUM(sftp),SUM(scp),SUM(forwarding),SUM(admitted AND NOT post_mode),
 SUM(admitted AND NOT post_mode AND post_forwarding),SUM(admitted AND NOT post_mode AND post_command),
 SUM(admitted AND NOT post_mode AND NOT (post_forwarding OR post_command OR post_file)),
 SUM(COALESCE(start_bucket IN (SELECT bucket FROM shared),0))
FROM counted GROUP BY port ORDER BY port`
	return query, args
}
