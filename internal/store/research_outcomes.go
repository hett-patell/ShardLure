package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ResearchOutcomeGrace is the stated quiet period after a session's last
// observed event that settles it when Cowrie never recorded a close. It is
// deliberately longer than the script settle window (10 minutes) so a
// command-driven session is not called finished while a late command could
// still arrive. It is a display convention, not proof the attacker
// disconnected.
const ResearchOutcomeGrace = 15 * time.Minute

// Disjoint session outcomes. An unsettled session is disclosed as incomplete
// rather than assigned to a settled category.
const (
	ResearchOutcomeNoAuth          = "no_auth"
	ResearchOutcomeAuthRejected    = "auth_rejected"
	ResearchOutcomeAcceptedNoAct   = "accepted_no_action"
	ResearchOutcomeTunnel          = "tunnel"
	ResearchOutcomeCommands        = "commands"
	ResearchOutcomeTransfer        = "transfer"
	ResearchOutcomeMixed           = "mixed"
	ResearchOutcomeIncomplete      = "incomplete"
	researchCompletenessClosed     = "closed"
	researchCompletenessGrace      = "grace"
	researchCompletenessIncomplete = "incomplete"
)

// researchOutcomeOrder fixes aggregation order and keeps "incomplete" last.
var researchOutcomeOrder = []string{
	ResearchOutcomeNoAuth,
	ResearchOutcomeAuthRejected,
	ResearchOutcomeAcceptedNoAct,
	ResearchOutcomeTunnel,
	ResearchOutcomeCommands,
	ResearchOutcomeTransfer,
	ResearchOutcomeMixed,
	ResearchOutcomeIncomplete,
}

// ResearchOutcomeOptions selects the cohort and the bounded pages. Since and
// Until bound an explicit Cowrie connection start (kind='connect'). Now is the
// reference instant for the grace decision and is injectable so the
// completeness rules are testable without sleeping.
type ResearchOutcomeOptions struct {
	Since, Until, Now time.Time
	Grace             time.Duration
	SessionLimit      int
	ContributionLimit int
}

func (o ResearchOutcomeOptions) grace() time.Duration {
	if o.Grace > 0 {
		return o.Grace
	}
	return ResearchOutcomeGrace
}

func (o ResearchOutcomeOptions) now() time.Time {
	if !o.Now.IsZero() {
		return o.Now.UTC()
	}
	return time.Now().UTC()
}

func (o ResearchOutcomeOptions) sessionLimit() int {
	if o.SessionLimit > 0 {
		return min(o.SessionLimit, 500)
	}
	return 200
}

func (o ResearchOutcomeOptions) contributionLimit() int {
	if o.ContributionLimit > 0 {
		return min(o.ContributionLimit, 500)
	}
	return 100
}

// ResearchOutcomeSession is one cohort session after classification. Post
// counters ignore every action before the first accepted login, so a command
// tried while unauthenticated cannot turn an accepted no-action session into a
// command session.
type ResearchOutcomeSession struct {
	SessionID      string
	SrcIP          string
	ActorID        string
	Start          time.Time
	LastSeen       time.Time
	AcceptedAt     time.Time
	DurationMs     int64
	Completeness   string
	Outcome        string
	Events         int
	FailedAttempts int
	Commands       int
	PostCommands   int
	PostTunnels    int
	PostTransfers  int
}

// ResearchOutcomeCount is one disjoint category's session count.
type ResearchOutcomeCount struct {
	Category string
	Sessions int
}

// ResearchContribution names the exact event (and capture job, when one was
// discovered) that contributed a post-login action. It never carries command,
// URL, filename or credential text.
type ResearchContribution struct {
	SessionID       string
	EventID         int64
	Kind            string
	TS              time.Time
	JobID           int64
	JobState        string
	JobReason       string
	ResultSHA256    string
	DiscoveryReason string
}

// ResearchOutcomes is one windowed cohort plus the bounded evidence pages.
type ResearchOutcomes struct {
	Since, Until    time.Time
	Grace           time.Duration
	TotalSessions   int
	Counts          []ResearchOutcomeCount
	RequestModes    ResearchRequestModeCounts
	Sessions        []ResearchOutcomeSession
	Incomplete      []ResearchOutcomeSession
	IncompleteTotal int
	Contributions   []ResearchContribution
}

// ResearchArchiveTransfer is one Cowrie transfer event and its capture job's
// current outcome. Rows with JobID 0 have no capture job; DiscoveryReason is
// set when the event was rejected before a job existed.
type ResearchArchiveTransfer struct {
	FileObservation
	EventID         int64
	Kind            string
	TS              time.Time
	JobID           int64
	State           string
	Reason          string
	ResultSHA256    string
	ResultSize      int64
	DiscoveryReason string
}

// ResearchArchive is one session's transfer evidence. ArchivedDistinctHashes
// counts distinct archived result hashes across every transfer in the session,
// not just the bounded page. It is not a disk-integrity or execution verdict.
type ResearchArchive struct {
	SessionID              string
	TotalTransfers         int
	ArchivedJobs           int
	ArchivedDistinctHashes int
	Transfers              []ResearchArchiveTransfer
	// Sensor observations are independent of the capture events/jobs above.
	TotalTransferObservations int
	TransferObservationCounts []ResearchTransferObservationCount
	TransferObservations      []ResearchTransferObservation
}

// researchEventExactTS renders an event's exact UTC key. Native v20+ rows use
// their stored fixed-width key; pre-v20 rows go through the registered exact
// parser. Both forms are fixed-width, so text comparison is also chronological.
func researchEventExactTS(alias string) string {
	return "CASE WHEN " + alias + ".ts_unix_ns IS NOT NULL THEN " + alias + ".ts ELSE shardlure_event_time(" + alias + ".ts," + alias + ".id) END"
}

// researchWindowConnects selects explicit Cowrie connection starts in
// [since,until), using the native ts index and the shrinking partial legacy
// index. Session re-connects are deduplicated by the caller.
func researchWindowConnects(since, until time.Time) (string, []any) {
	sinceKey, untilKey := formatFixedUTC(since), formatFixedUTC(until)
	return `SELECT session_id, ts AS exact_ts FROM events INDEXED BY idx_events_kind_ts
WHERE ts_unix_ns IS NOT NULL AND source='cowrie' AND kind='connect' AND session_id<>'' AND ts>=? AND ts<?
UNION ALL
SELECT session_id, shardlure_event_time(ts,id) AS exact_ts
FROM events INDEXED BY idx_events_legacy_ts
WHERE ts_unix_ns IS NULL AND source='cowrie' AND kind='connect' AND session_id<>'' AND shardlure_event_time(ts,id)>=? AND shardlure_event_time(ts,id)<?`,
		[]any{sinceKey, untilKey, sinceKey, untilKey}
}

// researchOutcomeEventCTE builds the shared cohort/event CTE. Candidate
// sessions have at least one connect in the window; their first connect is
// then resolved across all time so a session cannot enter the cohort on a
// duplicate connect after its real start. Regular and sensor evidence is
// bounded by the first start, any exact close, and the caller's as-of time.
func researchOutcomeEventCTE(since, until, now time.Time) (string, []any) {
	connects, args := researchWindowConnects(since, until)
	exact := researchEventExactTS("e")
	cte := `WITH cand AS (SELECT DISTINCT session_id FROM (` + connects + `)),
starts AS (
  SELECT e.session_id, MIN(` + exact + `) AS start_ts
  FROM cand c
  CROSS JOIN events e INDEXED BY idx_events_session
  WHERE e.source='cowrie' AND e.kind='connect' AND e.session_id=c.session_id
  GROUP BY e.session_id
  HAVING MIN(` + exact + `)>=? AND MIN(` + exact + `)<?
),
limits AS (
  SELECT s.*, ? AS now_ts,
    (SELECT r.ts FROM research_sensor_evidence r
     WHERE r.session_id=s.session_id AND r.kind='close' AND r.ts>=s.start_ts
     ORDER BY r.ts LIMIT 1) AS close_ts
  FROM starts s
),
lifetime AS (
  SELECT *, MIN(now_ts, COALESCE(close_ts, now_ts)) AS end_ts FROM limits
),
ev AS (
  SELECT e.id, e.session_id, e.kind, ` + exact + ` AS exact_ts,
         COALESCE(e.src_ip,'') AS src_ip, COALESCE(e.actor_id,'') AS actor_id
  FROM lifetime s
  CROSS JOIN events e INDEXED BY idx_events_session
  WHERE e.source='cowrie' AND e.session_id=s.session_id
    AND ` + exact + `>=s.start_ts AND ` + exact + `<=s.end_ts
),
marked AS (
  SELECT *, MIN(CASE WHEN kind='accepted' THEN exact_ts END) OVER (PARTITION BY session_id) AS accepted_ts
  FROM ev
)`
	args = append(args, formatFixedUTC(since), formatFixedUTC(until), formatFixedUTC(now))
	return cte, args
}

func researchOutcomeCohortQuery(since, until, now time.Time) (string, []any) {
	cte, args := researchOutcomeEventCTE(since, until, now)
	return cte + `,
agg AS (
  SELECT session_id, MIN(exact_ts) AS start_ts, MAX(exact_ts) AS last_ts,
    MAX(accepted_ts) AS accepted_ts,
    COUNT(*) AS events,
    SUM(kind IN ('failed_password','failed_publickey','invalid_user')) AS failed_attempts,
    SUM(kind='command') AS commands_total,
    SUM(kind='command' AND accepted_ts IS NOT NULL AND exact_ts>=accepted_ts) AS post_commands,
    SUM(kind='tunnel' AND accepted_ts IS NOT NULL AND exact_ts>=accepted_ts) AS post_tunnels,
    SUM(kind IN ('file_upload','file_download') AND accepted_ts IS NOT NULL AND exact_ts>=accepted_ts) AS post_transfers,
    MAX(src_ip) AS src_ip, MAX(actor_id) AS actor_id
  FROM marked GROUP BY session_id
)
SELECT a.session_id, a.start_ts,
  MAX(a.last_ts, COALESCE((
    SELECT MAX(r.ts) FROM research_sensor_evidence r
    WHERE r.session_id=a.session_id AND r.ts>=l.start_ts AND r.ts<=l.end_ts), a.last_ts)),
  a.accepted_ts, COALESCE(m.duration_ms,0),
  COALESCE(l.close_ts<=l.now_ts, COALESCE(m.duration_ms,0)>0) AS closed,
  a.events, a.failed_attempts, a.commands_total, a.post_commands, a.post_tunnels, a.post_transfers,
  COALESCE(a.src_ip,''), COALESCE(a.actor_id,''),
  COALESCE((
    SELECT MAX(r.value='exec') + 2*MAX(r.value='shell') + 4*MAX(r.value='sftp')
    FROM research_sensor_evidence r
    WHERE r.session_id=a.session_id AND r.kind='request'
      AND r.ts>a.accepted_ts AND r.ts<=l.end_ts),0) AS modes
FROM agg a
JOIN lifetime l ON l.session_id=a.session_id
LEFT JOIN cowrie_session_meta m ON m.session_id=a.session_id
ORDER BY a.start_ts DESC, a.session_id DESC`, args
}

func researchContributionQuery(since, until, now time.Time, limit int) (string, []any) {
	cte, args := researchOutcomeEventCTE(since, until, now)
	query := cte + `,
contrib AS (
  SELECT session_id, id, kind, exact_ts
  FROM marked
  WHERE accepted_ts IS NOT NULL AND exact_ts>=accepted_ts
    AND kind IN ('command','tunnel','file_upload','file_download')
)
SELECT c.session_id, c.id, c.kind, c.exact_ts,
  COALESCE(j.id,0), COALESCE(j.state,''), COALESCE(j.reason,''), COALESCE(j.result_sha256,''),
  COALESCE(d.reason,'')
FROM contrib c
LEFT JOIN capture_file_jobs j ON j.event_id=c.id
LEFT JOIN capture_discovery_errors d ON d.event_id=c.id
ORDER BY c.exact_ts DESC, c.id DESC
LIMIT ?`
	return query, append(args, limit)
}

// ResearchSessionOutcomes classifies sessions whose explicit Cowrie connection
// started in the selected window. Action before the first accepted login is
// ignored for the post-login counters. A session settles on a recorded close
// or after the stated grace with no activity; anything newer is disclosed as
// incomplete instead of guessed.
func (s *Store) ResearchSessionOutcomes(ctx context.Context, opts ResearchOutcomeOptions) (ResearchOutcomes, error) {
	out := ResearchOutcomes{Since: opts.Since, Until: opts.Until, Grace: opts.grace()}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if !opts.Until.After(opts.Since) {
		out.Counts = zeroResearchOutcomeCounts()
		return out, nil
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	now := opts.now()
	limit := opts.sessionLimit()
	query, args := researchOutcomeCohortQuery(opts.Since, opts.Until, now)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return out, err
	}
	// Rows arrive newest-start first. Counters are updated as each row streams;
	// only the two bounded pages are retained, so a wide attacker-driven cohort
	// still costs O(1) Go memory per row rather than a full slice.
	counts := make(map[string]int, len(researchOutcomeOrder))
	for rows.Next() {
		var sess ResearchOutcomeSession
		var startTS, lastTS string
		var acceptedTS sql.NullString
		var closed bool
		var modes int
		if err := rows.Scan(&sess.SessionID, &startTS, &lastTS, &acceptedTS, &sess.DurationMs, &closed,
			&sess.Events, &sess.FailedAttempts, &sess.Commands, &sess.PostCommands, &sess.PostTunnels, &sess.PostTransfers,
			&sess.SrcIP, &sess.ActorID, &modes); err != nil {
			rows.Close()
			return out, err
		}
		if sess.Start, err = time.Parse(time.RFC3339Nano, startTS); err != nil {
			rows.Close()
			return out, fmt.Errorf("research outcome session %s start: %w", sess.SessionID, err)
		}
		if sess.LastSeen, err = time.Parse(time.RFC3339Nano, lastTS); err != nil {
			rows.Close()
			return out, fmt.Errorf("research outcome session %s last: %w", sess.SessionID, err)
		}
		if acceptedTS.Valid && acceptedTS.String != "" {
			if sess.AcceptedAt, err = time.Parse(time.RFC3339Nano, acceptedTS.String); err != nil {
				rows.Close()
				return out, fmt.Errorf("research outcome session %s accepted: %w", sess.SessionID, err)
			}
			// Equal timestamps cannot establish ordering across the two ledgers.
			out.RequestModes.Exec += modes & 1
			out.RequestModes.Shell += (modes >> 1) & 1
			out.RequestModes.SFTP += (modes >> 2) & 1
			if modes == 0 {
				out.RequestModes.Unavailable++
			}
		}
		classifyResearchOutcome(&sess, closed, now, out.Grace)
		counts[sess.Outcome]++
		out.TotalSessions++
		if len(out.Sessions) < limit {
			out.Sessions = append(out.Sessions, sess)
		}
		if sess.Outcome == ResearchOutcomeIncomplete {
			out.IncompleteTotal++
			if len(out.Incomplete) < limit {
				out.Incomplete = append(out.Incomplete, sess)
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()
	out.Counts = researchOutcomeCounts(counts)

	contribQuery, contribArgs := researchContributionQuery(opts.Since, opts.Until, now, opts.contributionLimit())
	crows, err := tx.QueryContext(ctx, contribQuery, contribArgs...)
	if err != nil {
		return out, err
	}
	for crows.Next() {
		var c ResearchContribution
		var ts string
		if err := crows.Scan(&c.SessionID, &c.EventID, &c.Kind, &ts, &c.JobID,
			&c.JobState, &c.JobReason, &c.ResultSHA256, &c.DiscoveryReason); err != nil {
			crows.Close()
			return out, err
		}
		if c.TS, err = time.Parse(time.RFC3339Nano, ts); err != nil {
			crows.Close()
			return out, fmt.Errorf("research contribution event %d: %w", c.EventID, err)
		}
		out.Contributions = append(out.Contributions, c)
	}
	if err := crows.Err(); err != nil {
		crows.Close()
		return out, err
	}
	crows.Close()
	return out, tx.Commit()
}

func classifyResearchOutcome(sess *ResearchOutcomeSession, closed bool, now time.Time, grace time.Duration) {
	switch {
	case closed:
		sess.Completeness = researchCompletenessClosed
	case !sess.LastSeen.Add(grace).After(now):
		sess.Completeness = researchCompletenessGrace
	default:
		sess.Completeness = researchCompletenessIncomplete
		sess.Outcome = ResearchOutcomeIncomplete
		return
	}
	switch {
	case sess.AcceptedAt.IsZero() && sess.FailedAttempts > 0:
		sess.Outcome = ResearchOutcomeAuthRejected
	case sess.AcceptedAt.IsZero():
		sess.Outcome = ResearchOutcomeNoAuth
	case sess.PostCommands == 0 && sess.PostTunnels == 0 && sess.PostTransfers == 0:
		sess.Outcome = ResearchOutcomeAcceptedNoAct
	case researchActionKinds(sess) > 1:
		sess.Outcome = ResearchOutcomeMixed
	case sess.PostTunnels > 0:
		sess.Outcome = ResearchOutcomeTunnel
	case sess.PostCommands > 0:
		sess.Outcome = ResearchOutcomeCommands
	default:
		sess.Outcome = ResearchOutcomeTransfer
	}
}

func researchActionKinds(sess *ResearchOutcomeSession) int {
	n := 0
	if sess.PostCommands > 0 {
		n++
	}
	if sess.PostTunnels > 0 {
		n++
	}
	if sess.PostTransfers > 0 {
		n++
	}
	return n
}

func zeroResearchOutcomeCounts() []ResearchOutcomeCount {
	out := make([]ResearchOutcomeCount, 0, len(researchOutcomeOrder))
	for _, category := range researchOutcomeOrder {
		out = append(out, ResearchOutcomeCount{Category: category})
	}
	return out
}

func researchOutcomeCounts(counts map[string]int) []ResearchOutcomeCount {
	out := make([]ResearchOutcomeCount, 0, len(researchOutcomeOrder))
	for _, category := range researchOutcomeOrder {
		out = append(out, ResearchOutcomeCount{Category: category, Sessions: counts[category]})
	}
	return out
}

// ResearchSessionArchive returns one session's transfer events and capture
// outcomes. It never selects URLs, commands, filenames, hashes of expected
// content, local paths or credentials. ArchivedDistinctHashes is computed over
// every transfer in the session, not over the bounded page.
func (s *Store) ResearchSessionArchive(ctx context.Context, sessionID string, limit int) (ResearchArchive, error) {
	out := ResearchArchive{SessionID: sessionID}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return out, nil
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	const transferPredicate = `e.source='cowrie' AND e.session_id=? AND e.kind IN ('file_upload','file_download')`
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
  COALESCE(SUM(COALESCE(j.state,'')='archived'),0),
  COUNT(DISTINCT CASE WHEN j.state='archived' AND length(j.result_sha256)=64
    AND lower(j.result_sha256) NOT GLOB '*[^0-9a-f]*' THEN lower(j.result_sha256) END)
FROM events e
LEFT JOIN capture_file_jobs j ON j.event_id=e.id
WHERE `+transferPredicate, sessionID).Scan(&out.TotalTransfers, &out.ArchivedJobs, &out.ArchivedDistinctHashes); err != nil {
		return out, err
	}

	query := `SELECT e.id, e.kind, ` + researchEventExactTS("e") + ` AS exact_ts,
  ` + fileActivityKindSQL + `, ` + sftpCloseReasonSQL + `,
  COALESCE(j.id,0), COALESCE(j.state,''), COALESCE(j.reason,''), COALESCE(j.result_sha256,''), COALESCE(j.result_size,0),
  COALESCE(d.reason,'')
FROM events e INDEXED BY idx_events_session
LEFT JOIN capture_file_jobs j ON j.event_id=e.id
LEFT JOIN capture_discovery_errors d ON d.event_id=e.id
WHERE ` + transferPredicate + `
ORDER BY exact_ts DESC, e.id DESC
LIMIT ?`
	rows, err := tx.QueryContext(ctx, query, sessionID, limit)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var t ResearchArchiveTransfer
		var ts string
		if err := rows.Scan(&t.EventID, &t.Kind, &ts, &t.Activity, &t.SFTPCloseReason, &t.JobID, &t.State, &t.Reason,
			&t.ResultSHA256, &t.ResultSize, &t.DiscoveryReason); err != nil {
			rows.Close()
			return out, err
		}
		if t.TS, err = time.Parse(time.RFC3339Nano, ts); err != nil {
			rows.Close()
			return out, fmt.Errorf("research archive event %d: %w", t.EventID, err)
		}
		out.Transfers = append(out.Transfers, t)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()
	if err := readResearchTransferObservations(ctx, tx, sessionID, limit, &out); err != nil {
		return out, err
	}
	return out, tx.Commit()
}
