package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// FunnelCounts is one time window of the payload funnel: how many Cowrie
// sessions reached each stage, how many distinct payloads were captured, how
// many of those were seen for the first time, and how many submissions each
// sharing ledger recorded. It exists so every payload-yield change (re-fetch,
// second-stage harvesting, realism fixes) reports a measured before/after
// instead of an impression (payload-yield spec, Phase 0).
//
// The transfer fields are separate observations, not funnel stages: an upload
// and a download are different attacker actions, and archive outcomes are
// properties of the capture queue, not a later step in the session funnel.
// Keeping them apart avoids implying a sequential ratio between counts that
// have no shared denominator.
type FunnelCounts struct {
	Connected, AuthFailed, LoggedIn, RanCommands, Tunnel, DownloadAttempt int64
	// TransferSignals excludes local and unclassified file events. Keep
	// DownloadAttempt on its historic definition for dashboard integrations.
	TransferSignals                              int64
	Captured, NewPayloads                        int64
	SharedBazaar, SharedURLhaus, SharedThreatFox int64

	// UploadEvents/DownloadEvents count Cowrie network file events (not
	// sessions). FailedDownloads is the subset explicitly reported as failed
	// by Cowrie, independent of the archive job. Each event is counted once by
	// UploadArchived/UploadPending/UploadRejected (or the Download trio):
	// archived means a capture job reached state 'archived'; pending includes
	// pending/retry/leased jobs and events with no capture job at all
	// (untracked); rejected groups rejected and failed jobs.
	UploadEvents, DownloadEvents, FailedDownloads       int64
	UploadArchived, UploadPending, UploadRejected       int64
	DownloadArchived, DownloadPending, DownloadRejected int64

	// UploadHashes/DownloadHashes count distinct non-empty result hashes among
	// archived jobs only. A pending or rejected job has no observed payload
	// hash we can vouch for, and a job's expected hash is attacker-supplied.
	UploadHashes, DownloadHashes int64

	// Non-transfer file events and separately recorded TTY artifacts.
	RedirectEvents, StdinEvents, UnknownFileEvents, TTYRecordings int64
}

// Cowrie's normalized file_download kind includes local writes and failures.
// Keep the raw JSON behind a lazy CASE: it can be missing or clipped, and most
// events aren't file events at all. file_upload, unlike file_download, maps
// one-to-one. A path or URL-looking command alone never proves a download.
// The events table (or a window of it) must be aliased as e.
const fileActivityKindSQL = `CASE
  WHEN e.source IS NOT 'cowrie' THEN 'unknown'
  WHEN e.kind='file_upload' THEN 'upload'
  WHEN e.kind IS NOT 'file_download' THEN 'unknown'
  WHEN json_valid(e.raw) IS NOT 1 THEN 'unknown'
  WHEN json_extract(e.raw,'$.eventid')='cowrie.session.file_download.failed' THEN 'download_failed'
  WHEN json_extract(e.raw,'$.eventid') IS NOT 'cowrie.session.file_download' THEN 'unknown'
  WHEN json_extract(e.raw,'$.message') GLOB 'Saved redir contents with SHA-256*' THEN
    CASE WHEN json_type(e.raw,'$.destfile') IS NULL OR
      (json_type(e.raw,'$.destfile')='text' AND json_extract(e.raw,'$.destfile')<>'')
      THEN 'redirect' ELSE 'unknown' END
  WHEN json_extract(e.raw,'$.message') GLOB 'Saved stdin contents with SHA-256*' THEN
    CASE WHEN json_type(e.raw,'$.destfile') IS NULL OR json_extract(e.raw,'$.destfile')=''
      THEN 'stdin' ELSE 'unknown' END
  WHEN json_type(e.raw,'$.url')='text' AND (
    lower(json_extract(e.raw,'$.url')) GLOB 'http://[a-z0-9[]*' OR
    lower(json_extract(e.raw,'$.url')) GLOB 'https://[a-z0-9[]*' OR
    lower(json_extract(e.raw,'$.url')) GLOB 'ftp://[a-z0-9[]*' OR
    lower(json_extract(e.raw,'$.url')) GLOB 'tftp://[a-z0-9[]*'
  ) THEN 'download'
  ELSE 'unknown'
END`

// A command reference is not proof a transfer ran. Match the historical
// command predicate, including FTP and TFTP, without changing the old metric.
const funnelCommandReference = `kind='command' AND (instr(command,'http://')>0 OR instr(command,'https://')>0 OR instr(command,'ftp://')>0 OR instr(command,'tftp ')>0 OR instr(command,'tftp'||char(9))>0 OR instr(lower(command),'/dev/tcp/')>0)`

const funnelLegacyDownloadPredicate = `kind IN ('file_download','file_upload') OR (` + funnelCommandReference + `)`
const funnelTransferPredicate = `activity IN ('upload','download','download_failed') OR (` + funnelCommandReference + `)`

// funnelAuthKinds are the failed-authentication event kinds Cowrie records
// before (or instead of) an accepted login. AuthFailed counts sessions with at
// least one of them; it is not a subset relation with LoggedIn, because a
// session may both fail and later authenticate.
const funnelAuthKinds = `'failed_password','failed_publickey','invalid_user'`

// funnelLedgerCountSQL counts one submission ledger's rows at or after a
// fixed-width UTC key. It reads the v22 exact time keys the same way
// orderedLedgerQuery does — the indexed native key, plus shardlure_time_key
// over the shrinking legacy rows — instead of julianday(raw): julianday turns a
// malformed timestamp into NULL, which silently drops the row, and rounds near
// the boundary. shardlure_time_key errors on a malformed value instead, so the
// funnel fails closed exactly like the ledgers' own Stats. extra is an optional
// AND-ed filter on a private constant, never caller input.
func funnelLedgerCountSQL(ledger submissionLedger, extra string) string {
	d := submissionLedgers[ledger]
	if extra != "" {
		extra = " AND (" + extra + ")"
	}
	return "SELECT (SELECT COUNT(*) FROM " + d.table + " INDEXED BY idx_" + d.prefix + "_time_key WHERE " + d.key + " IS NOT NULL AND " + d.key + ">=?" + extra +
		") + (SELECT COUNT(*) FROM " + d.table + " INDEXED BY idx_" + d.prefix + "_legacy_time WHERE " + d.key + " IS NULL AND shardlure_time_key(" + d.timestamp + ")>=?" + extra + ")"
}

// PayloadFunnel counts the funnel for events and payloads at or after since.
//
// Session stages are Cowrie-only and count distinct non-empty session ids
// (journal has no session ids and its "accepted" is a real-sshd login).
// AuthFailed is the failed-authentication counterpart of LoggedIn (accepted);
// Tunnel counts sessions whose Cowrie direct-tcpip proxy/pivot events were
// recorded. Transfer telemetry counts file events and their capture outcomes,
// by direction, from the same snapshot.
//
// Captured is the distinct sha256s with a shareable row (the MalwareBazaar
// candidate predicate: status fetched, sha256 set, size and origin from pol)
// whose last successful fetch falls in the window — the same pool
// ArtifactsForShare sees, so the funnel never claims payloads
// the share path would refuse. A zero SharePolicy selects nothing, failing
// closed like ArtifactsForShare.
//
// NewPayloads is a subset of Captured by construction: a captured hash is new
// when *no* row of that hash, under any origin or status, was first observed
// before since. Judging over every row (not only shareable or in-window ones)
// is deliberate: a payload first seen last month as an observation-only or
// differently-originated row is not new just because a shareable fetch
// arrived today. Observation-only rows (RecordArtifactObservation: fetched but
// no fetch time) can therefore make a hash "old" but never make one captured.
//
// All queries run in one read-only transaction so the stages are one database
// snapshot; without it live ingest and sharing between queries could, for
// example, count an upload against a capture count read a moment earlier.
func (s *Store) PayloadFunnel(ctx context.Context, since time.Time, pol SharePolicy) (FunnelCounts, error) {
	var out FunnelCounts
	// The lazy tables are created before the transaction opens: ensure* takes
	// writeMu (not reentrant) and may run DDL, so it must never run inside one.
	for _, ensure := range []func() error{s.ensureArtifactsTable, s.ensureFileCaptureTable, s.ensureBazaarUploadsTable, s.ensureURLhausTable, s.ensureThreatFoxTable} {
		if err := ensure(); err != nil {
			return out, err
		}
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	// Only file events need raw evidence. Classify that narrow window once,
	// retaining session-less events for archive telemetry but not for stages.
	// +source keeps SQLite off the full-history (source,session_id,ts) index.
	files, args := globalEventTimeBranches("id,session_id,source,kind,raw", &since,
		"+source='cowrie' AND kind IN ('file_upload','file_download')", nil)
	window, sessionArgs := globalEventTimeBranches("session_id,kind,command", &since,
		"+source='cowrie' AND session_id<>'' AND kind IN ('connect','accepted','command','tunnel',"+funnelAuthKinds+")", nil)
	args = append(args, sessionArgs...)
	args = append(args, captureTime(since))
	query := `WITH files AS MATERIALIZED (
  SELECT e.id,e.session_id,e.kind,` + fileActivityKindSQL + ` AS activity FROM (` + files + `) e
), sessions AS (
  SELECT session_id,kind,command,NULL AS activity FROM (` + window + `)
  UNION ALL
  SELECT session_id,kind,NULL,activity FROM files WHERE session_id<>''
), stages AS (
  SELECT
    COUNT(DISTINCT CASE WHEN kind='connect' THEN session_id END),
    COUNT(DISTINCT CASE WHEN kind IN (` + funnelAuthKinds + `) THEN session_id END),
    COUNT(DISTINCT CASE WHEN kind='accepted' THEN session_id END),
    COUNT(DISTINCT CASE WHEN kind='command' THEN session_id END),
    COUNT(DISTINCT CASE WHEN kind='tunnel' THEN session_id END),
    COUNT(DISTINCT CASE WHEN ` + funnelLegacyDownloadPredicate + ` THEN session_id END),
    COUNT(DISTINCT CASE WHEN ` + funnelTransferPredicate + ` THEN session_id END)
  FROM sessions
), telemetry AS (
  SELECT
    COUNT(*) FILTER (WHERE activity='upload'),
    COUNT(*) FILTER (WHERE activity IN ('download','download_failed')),
    COUNT(*) FILTER (WHERE activity='download_failed'),
    COUNT(*) FILTER (WHERE activity='redirect'),
    COUNT(*) FILTER (WHERE activity='stdin'),
    COUNT(*) FILTER (WHERE activity='unknown'),
    COUNT(*) FILTER (WHERE activity='upload' AND j.state='archived'),
    COUNT(*) FILTER (WHERE activity='upload' AND (j.id IS NULL OR j.state IN ('pending','retry','leased'))),
    COUNT(*) FILTER (WHERE activity='upload' AND j.state IN ('rejected','failed')),
    COUNT(*) FILTER (WHERE activity IN ('download','download_failed') AND j.state='archived'),
    COUNT(*) FILTER (WHERE activity IN ('download','download_failed') AND (j.id IS NULL OR j.state IN ('pending','retry','leased'))),
    COUNT(*) FILTER (WHERE activity IN ('download','download_failed') AND j.state IN ('rejected','failed')),
    COUNT(DISTINCT j.result_sha256) FILTER (WHERE activity='upload' AND j.state='archived' AND j.result_sha256<>''),
    COUNT(DISTINCT j.result_sha256) FILTER (WHERE activity='download' AND j.state='archived' AND j.result_sha256<>'')
  FROM files f LEFT JOIN capture_file_jobs j ON j.event_id=f.id
)
SELECT stages.*,telemetry.*,
  (SELECT COUNT(*) FROM artifacts INDEXED BY idx_artifacts_created
   WHERE created_at>=? AND origin='cowrie_tty' AND status='fetched')
FROM stages CROSS JOIN telemetry`
	if err := tx.QueryRowContext(ctx, query, args...).Scan(
		&out.Connected, &out.AuthFailed, &out.LoggedIn, &out.RanCommands, &out.Tunnel, &out.DownloadAttempt, &out.TransferSignals,
		&out.UploadEvents, &out.DownloadEvents, &out.FailedDownloads,
		&out.RedirectEvents, &out.StdinEvents, &out.UnknownFileEvents,
		&out.UploadArchived, &out.UploadPending, &out.UploadRejected,
		&out.DownloadArchived, &out.DownloadPending, &out.DownloadRejected,
		&out.UploadHashes, &out.DownloadHashes, &out.TTYRecordings); err != nil {
		return out, err
	}

	if pol.MinBytes > 0 && len(pol.Origins) > 0 {
		sinceText := since.UTC().Format(time.RFC3339Nano)
		// Bind order follows the text: NOT EXISTS cutoff, size, origins, fetch cutoff.
		ph := make([]string, len(pol.Origins))
		qargs := []any{sinceText, pol.MinBytes}
		for i, o := range pol.Origins {
			ph[i] = "?"
			qargs = append(qargs, o)
		}
		qargs = append(qargs, sinceText)
		// Artifact times are julianday-compared like every other artifact
		// window (legacy rows are not fixed-width); the table is small.
		q := `SELECT COUNT(*), COALESCE(SUM(NOT EXISTS (
    SELECT 1 FROM artifacts o WHERE o.sha256=c.sha256
      AND julianday(COALESCE(NULLIF(o.first_observed_at,''),o.created_at))<julianday(?))),0)
FROM (SELECT DISTINCT sha256 FROM artifacts
  WHERE status='fetched' AND sha256 IS NOT NULL AND sha256<>'' AND size_bytes>=?
    AND origin IN (` + strings.Join(ph, ",") + `)
    AND julianday(last_successful_fetch_at)>=julianday(?)) c`
		if err := tx.QueryRowContext(ctx, q, qargs...).Scan(&out.Captured, &out.NewPayloads); err != nil {
			return out, err
		}
	}

	key := formatFixedUTC(since)
	// A duplicate MalwareBazaar answer contributed nothing new to the
	// community, so it is not counted as shared. The ledgers are upserts, so a
	// row counts at its latest submission time.
	ledgers := []struct {
		dst   *int64
		query string
	}{
		{&out.SharedBazaar, funnelLedgerCountSQL(bazaarLedger, "COALESCE(response_status,'')<>'file_already_known'")},
		// A listing check that found the URL already on URLhaus contributed
		// nothing new, exactly as bazaar's file_already_known does not count.
		// Historical already_queued rows are the same answer from an older
		// build, so both statuses are excluded.
		{&out.SharedURLhaus, funnelLedgerCountSQL(urlhausLedger, urlhausNotSubmittedWhere)},
		{&out.SharedThreatFox, funnelLedgerCountSQL(threatfoxLedger, threatfoxNotDuplicateWhere)},
	}
	for _, l := range ledgers {
		if err := tx.QueryRowContext(ctx, l.query, key, key).Scan(l.dst); err != nil {
			return out, err
		}
	}
	return out, tx.Commit()
}

// PayloadTransferDirection counts known sources of archived bytes per hash.
// The artifact origin alone can't distinguish these activities. A failed
// download is evidence of an attempt, not a source of bytes.
type PayloadTransferDirection struct {
	Uploads, Downloads, Redirects, Stdin int64
}

const payloadActivityCountsSQL = `
  COUNT(*) FILTER (WHERE activity='upload'),
  COUNT(*) FILTER (WHERE activity='download'),
  COUNT(*) FILTER (WHERE activity='redirect'),
  COUNT(*) FILTER (WHERE activity='stdin')`

// Label reserves "both" for upload + download. Mixtures involving local
// writes are "mixed"; no known activity yields an empty label.
func (d PayloadTransferDirection) Label() string {
	switch {
	case (d.Redirects > 0 || d.Stdin > 0) && (d.Uploads > 0 || d.Downloads > 0),
		d.Redirects > 0 && d.Stdin > 0:
		return "mixed"
	case d.Redirects > 0:
		return "redirect"
	case d.Stdin > 0:
		return "stdin"
	case d.Uploads > 0 && d.Downloads > 0:
		return "both"
	case d.Uploads > 0:
		return "upload"
	case d.Downloads > 0:
		return "download"
	default:
		return ""
	}
}

// PayloadTransferDirections reports the observed Cowrie transfer direction for
// each requested payload hash, limited to archived capture jobs whose source
// event fell at or after since. Hashes with no archived proof are absent from
// the result (callers should treat a missing key as unknown). Empty and
// duplicate hashes are ignored.
//
// The walk is bounded by the hash list, and only archived jobs count: pending
// or failed jobs have no observed result hash, and expected_sha256 on a
// download is empty or attacker-supplied.
func (s *Store) PayloadTransferDirections(ctx context.Context, since time.Time, hashes []string) (map[string]PayloadTransferDirection, error) {
	if len(hashes) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.ensureFileCaptureTable(); err != nil {
		return nil, err
	}
	wanted, err := json.Marshal(hashes)
	if err != nil {
		return nil, err
	}
	cutoff := formatFixedUTC(since)
	// Scan the capture ledger once. SQLite turns the requested hashes into
	// a membership set, and only matching archive jobs probe events by PK.
	// No new index build on startup and no capture-ledger scan per hash.
	rows, err := s.db.QueryContext(ctx, `
WITH linked AS MATERIALIZED (
  SELECT j.result_sha256,`+fileActivityKindSQL+` AS activity
  FROM capture_file_jobs j CROSS JOIN events e ON e.id=j.event_id
  WHERE j.state='archived' AND j.result_sha256<>''
    AND j.result_sha256 IN (SELECT value FROM json_each(?))
    AND e.source='cowrie' AND e.kind IN ('file_upload','file_download')
    AND ((e.ts_unix_ns IS NOT NULL AND e.ts>=?)
      OR (e.ts_unix_ns IS NULL AND shardlure_event_time(e.ts,e.id)>=?))
)
SELECT result_sha256,`+payloadActivityCountsSQL+`
FROM linked WHERE activity NOT IN ('unknown','download_failed')
GROUP BY result_sha256`, string(wanted), cutoff, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]PayloadTransferDirection, len(hashes))
	for rows.Next() {
		var sha string
		var dir PayloadTransferDirection
		if err := rows.Scan(&sha, &dir.Uploads, &dir.Downloads, &dir.Redirects, &dir.Stdin); err != nil {
			return nil, err
		}
		out[sha] = dir
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, ctx.Err()
}
