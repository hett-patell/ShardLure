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
	Captured, NewPayloads                                                 int64
	SharedBazaar, SharedURLhaus, SharedThreatFox                          int64

	// UploadEvents/DownloadEvents count Cowrie file-transfer events (not
	// sessions) in the window. Every event is classified exactly once by
	// UploadArchived/UploadPending/UploadRejected (or the Download trio):
	// archived means a capture job reached state 'archived'; pending includes
	// pending/retry/leased jobs and events with no capture job at all
	// (untracked); rejected groups rejected and failed jobs.
	UploadEvents, DownloadEvents                        int64
	UploadArchived, UploadPending, UploadRejected       int64
	DownloadArchived, DownloadPending, DownloadRejected int64

	// UploadHashes/DownloadHashes count distinct non-empty result hashes among
	// archived jobs only. A pending or rejected job has no observed payload
	// hash we can vouch for, and a job's expected hash is attacker-supplied.
	UploadHashes, DownloadHashes int64
}

// funnelDownloadPredicate identifies sessions with transfer signals: a Cowrie
// file transfer in either direction, or a command naming a remote address.
// Command text isn't proof a transfer ran. The match approximates
// capture.ExtractURLs in SQL, but is deliberately broader (it includes FTP
// and TFTP even though capture cannot fetch them).
const funnelDownloadPredicate = `kind IN ('file_download','file_upload') OR (kind='command' AND (instr(command,'http://')>0 OR instr(command,'https://')>0 OR instr(command,'ftp://')>0 OR instr(command,'tftp ')>0 OR instr(command,'tftp'||char(9))>0 OR instr(lower(command),'/dev/tcp/')>0))`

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

	// Command text feeds the session-level transfer-signal predicate only.
	window, args := globalEventTimeBranches("session_id,kind,command", &since,
		"source='cowrie' AND session_id<>'' AND kind IN ('connect','accepted','command','file_download','file_upload','tunnel',"+funnelAuthKinds+")", nil)
	query := `WITH w AS (` + window + `) SELECT
  COUNT(DISTINCT CASE WHEN kind='connect' THEN session_id END),
  COUNT(DISTINCT CASE WHEN kind IN (` + funnelAuthKinds + `) THEN session_id END),
  COUNT(DISTINCT CASE WHEN kind='accepted' THEN session_id END),
  COUNT(DISTINCT CASE WHEN kind='command' THEN session_id END),
  COUNT(DISTINCT CASE WHEN kind='tunnel' THEN session_id END),
  COUNT(DISTINCT CASE WHEN ` + funnelDownloadPredicate + ` THEN session_id END)
FROM w`
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&out.Connected, &out.AuthFailed, &out.LoggedIn, &out.RanCommands, &out.Tunnel, &out.DownloadAttempt); err != nil {
		return out, err
	}

	// File events need no session ID to be archived. Count them independently
	// of the session-scoped query, without loading unrelated command text.
	transferWindow, transferArgs := globalEventTimeBranches("id,kind", &since,
		"source='cowrie' AND kind IN ('file_upload','file_download')", nil)
	telemetry := `WITH w AS (` + transferWindow + `) SELECT
  COALESCE(SUM(kind='file_upload'),0),
  COALESCE(SUM(kind='file_download'),0),
  COALESCE(SUM(kind='file_upload' AND j.state='archived'),0),
  COALESCE(SUM(kind='file_upload' AND (j.id IS NULL OR j.state IN ('pending','retry','leased'))),0),
  COALESCE(SUM(kind='file_upload' AND j.state IN ('rejected','failed')),0),
  COALESCE(SUM(kind='file_download' AND j.state='archived'),0),
  COALESCE(SUM(kind='file_download' AND (j.id IS NULL OR j.state IN ('pending','retry','leased'))),0),
  COALESCE(SUM(kind='file_download' AND j.state IN ('rejected','failed')),0),
  COUNT(DISTINCT CASE WHEN kind='file_upload' AND j.state='archived' AND j.result_sha256<>'' THEN j.result_sha256 END),
  COUNT(DISTINCT CASE WHEN kind='file_download' AND j.state='archived' AND j.result_sha256<>'' THEN j.result_sha256 END)
FROM w LEFT JOIN capture_file_jobs j ON j.event_id=w.id`
	if err := tx.QueryRowContext(ctx, telemetry, transferArgs...).Scan(
		&out.UploadEvents, &out.DownloadEvents,
		&out.UploadArchived, &out.UploadPending, &out.UploadRejected,
		&out.DownloadArchived, &out.DownloadPending, &out.DownloadRejected,
		&out.UploadHashes, &out.DownloadHashes); err != nil {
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

// PayloadTransferDirection is the actual Cowrie transfer direction observed for
// one payload hash: archived capture jobs whose source event was a Cowrie
// file_upload and/or file_download. It is deliberately not derived from an
// artifact's origin or URL — an upload and a download both archive under
// origin cowrie_file_download, so only the linked event kind proves direction.
type PayloadTransferDirection struct {
	Uploads, Downloads int64
}

// Label renders the direction for an artifact row: "upload", "download",
// "both", or "" when no archived capture job proves a direction (unknown
// provenance). Empty is the fail-closed answer; an artifact row with no
// transfer evidence must not guess.
func (d PayloadTransferDirection) Label() string {
	switch {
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
SELECT j.result_sha256, SUM(e.kind='file_upload'), SUM(e.kind='file_download')
FROM capture_file_jobs j CROSS JOIN events e ON e.id=j.event_id
WHERE j.state='archived' AND j.result_sha256<>''
  AND j.result_sha256 IN (SELECT value FROM json_each(?))
  AND e.source='cowrie' AND e.kind IN ('file_upload','file_download')
  AND ((e.ts_unix_ns IS NOT NULL AND e.ts>=?)
    OR (e.ts_unix_ns IS NULL AND shardlure_event_time(e.ts,e.id)>=?))
GROUP BY j.result_sha256`, string(wanted), cutoff, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]PayloadTransferDirection, len(hashes))
	for rows.Next() {
		var sha string
		var dir PayloadTransferDirection
		if err := rows.Scan(&sha, &dir.Uploads, &dir.Downloads); err != nil {
			return nil, err
		}
		out[sha] = dir
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, ctx.Err()
}
