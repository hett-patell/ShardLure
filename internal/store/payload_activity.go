package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// A reason belongs to the file event that carried it. Never infer one from a
// session's duration, a nearby close, or a different handle on the connection.
const sftpCloseReasonSQL = `CASE WHEN e.kind='file_upload' AND json_valid(e.raw) THEN
  CASE WHEN json_extract(e.raw,'$.eventid')='cowrie.session.file_upload'
    AND json_extract(e.raw,'$.sftp_close_reason') IN ('closed','session_timeout','idle_timeout','hard_timeout','connection_lost')
    THEN json_extract(e.raw,'$.sftp_close_reason') ELSE '' END ELSE '' END`

type FileObservation struct {
	Activity        string
	SFTPCloseReason string
}

// FileObservations decorates a session or live feed via event IDs, without
// pulling raw Cowrie records (including credentials) through the web layer.
func (s *Store) FileObservations(ctx context.Context, events []*models.Event) (map[int64]FileObservation, error) {
	var ids []int64
	for _, e := range events {
		if e != nil && e.Source == models.SourceCowrie && (e.Kind == models.KindFileUp || e.Kind == models.KindFileDown) {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	keys, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT e.id, `+fileActivityKindSQL+`, `+sftpCloseReasonSQL+`
FROM events e WHERE e.id IN (SELECT value FROM json_each(?)) AND e.source='cowrie'`, string(keys))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]FileObservation, len(ids))
	for rows.Next() {
		var id int64
		var o FileObservation
		if err := rows.Scan(&id, &o.Activity, &o.SFTPCloseReason); err != nil {
			return nil, err
		}
		out[id] = o
	}
	return out, rows.Err()
}

// PayloadActivityRow is one Cowrie file event or one quarantine URL/epoch.
// Neither the raw event nor the potentially sensitive URL leaves the store.
type PayloadActivityRow struct {
	FileObservation
	TS                           time.Time
	SessionID, SrcIP             string
	Status, Reason, SHA256       string
	SizeBytes                    int64
	Attempts                     int
	Duplicate                    bool
	DeclaredBytes, ReceivedBytes *int64
}

var ErrActivityScope = errors.New("unknown payload activity scope")

// PayloadActivity applies the scope before the page limit: a burst of shell
// redirections or recordings must not crowd real uploads out of the feed.
// A URL's latest fetch attempt (or queue time) is not another Cowrie download.
func (s *Store) PayloadActivity(ctx context.Context, since, until time.Time, scope string, limit int) ([]PayloadActivityRow, error) {
	if limit < 1 || limit > 101 {
		limit = 101
	}
	var filter string
	switch scope {
	case "transfers":
		filter = "activity IN ('upload','download','download_failed','quarantine','harvest','refetch')"
	case "uploads":
		filter = "activity='upload'"
	case "downloads":
		filter = "activity IN ('download','download_failed')"
	case "quarantine":
		filter = "activity IN ('quarantine','harvest','refetch')"
	case "outcomes":
		// Wire observations have no stable event ID. Show them separately,
		// never attach one to a file by proximity or count a file twice.
		return s.uploadOutcomes(ctx, since, until, limit)
	case "local":
		filter = "activity IN ('redirect','stdin')"
	case "all":
		filter = "1"
	default:
		return nil, ErrActivityScope
	}
	if err := s.ensureFileCaptureTable(); err != nil {
		return nil, err
	}
	if err := s.ensureArtifactsTable(); err != nil {
		return nil, err
	}
	// Use the kind/time index, not the source/session index. Only carry IDs
	// and the ordering key through the merge; look up job results on the page.
	window, args := globalEventTimeBranches("id", &since, "+source='cowrie' AND kind IN ('file_upload','file_download')", nil)
	query := `WITH file_ids AS (` + window + `), signals AS (
  SELECT f.exact_ts AS at, f.id, 0 AS fetch, ` + fileActivityKindSQL + ` AS activity
  FROM file_ids f JOIN events e ON e.id=f.id
  UNION ALL
  SELECT shardlure_time_key(COALESCE(NULLIF(last_fetch_attempt_at,''),created_at)), id, 1,
    CASE WHEN fetch_epoch>0 THEN 'refetch' WHEN depth>0 THEN 'harvest' ELSE 'quarantine' END
  FROM artifacts WHERE origin='quarantine_fetch'
), page AS MATERIALIZED (
  SELECT at,id,fetch,activity FROM signals
  WHERE at>=? AND at<? AND ` + filter + ` ORDER BY at DESC,fetch,id DESC LIMIT ?
)
SELECT p.at,p.activity,COALESCE(e.session_id,a.session_id,''),COALESCE(e.src_ip,a.src_ip,''),
  CASE WHEN p.fetch THEN a.status WHEN j.id IS NOT NULL THEN j.state
    WHEN d.event_id IS NOT NULL THEN 'rejected' ELSE 'untracked' END,
  COALESCE(NULLIF(j.reason,''),d.reason,''),
  CASE WHEN p.fetch THEN a.attempt_count ELSE COALESCE(j.attempts,0) END,
  CASE WHEN p.fetch AND a.status='fetched' THEN COALESCE(a.sha256,'') WHEN j.state='archived' THEN j.result_sha256 ELSE '' END,
  CASE WHEN p.fetch THEN COALESCE(a.size_bytes,0) ELSE COALESCE(j.result_size,0) END,
  ` + sftpCloseReasonSQL + `,
  CASE WHEN json_valid(e.raw) THEN json_type(e.raw,'$.duplicate') IS 'true' ELSE 0 END OR
    EXISTS(SELECT 1 FROM artifacts old WHERE old.sha256=a.sha256 AND old.id<a.id
      AND old.status='fetched' AND old.origin IN ('cowrie_file_download','quarantine_fetch') AND old.sha256<>'')
FROM page p
LEFT JOIN events e ON p.fetch=0 AND e.id=p.id
LEFT JOIN capture_file_jobs j ON j.event_id=e.id
LEFT JOIN capture_discovery_errors d ON d.event_id=e.id
LEFT JOIN artifacts a ON a.id=CASE WHEN p.fetch THEN p.id ELSE
  (SELECT id FROM artifacts WHERE url='cowrie-event:'||p.id AND fetch_epoch=0) END
ORDER BY p.at DESC,p.fetch,p.id DESC`
	args = append(args, formatFixedUTC(since), formatFixedUTC(until), limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PayloadActivityRow
	for rows.Next() {
		var row PayloadActivityRow
		var ts string
		if err := rows.Scan(&ts, &row.Activity, &row.SessionID, &row.SrcIP, &row.Status, &row.Reason,
			&row.Attempts, &row.SHA256, &row.SizeBytes, &row.SFTPCloseReason, &row.Duplicate); err != nil {
			return nil, err
		}
		if row.TS, err = time.Parse(time.RFC3339Nano, ts); err != nil {
			return nil, err
		}
		if !validFileCaptureReason(row.Reason) && row.Reason != "too_many_urls" {
			row.Reason = ""
		}
		if !validCaptureHash(row.SHA256) {
			row.SHA256 = ""
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *Store) uploadOutcomes(ctx context.Context, since, until time.Time, limit int) ([]PayloadActivityRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ts,session_id,src_ip,value,`+researchTransferDisplayOutcome+`,
  NULLIF(declared_bytes,-1), NULLIF(received_bytes,-1)
FROM research_sensor_evidence WHERE kind='transfer' AND ts>=? AND ts<?
ORDER BY ts DESC, session_id DESC, value DESC, outcome DESC, declared_bytes DESC, received_bytes DESC, src_ip DESC LIMIT ?`,
		formatFixedUTC(since), formatFixedUTC(until), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PayloadActivityRow
	for rows.Next() {
		var row PayloadActivityRow
		var ts string
		if err := rows.Scan(&ts, &row.SessionID, &row.SrcIP, &row.Activity, &row.Status, &row.DeclaredBytes, &row.ReceivedBytes); err != nil {
			return nil, err
		}
		if row.TS, err = time.Parse(time.RFC3339Nano, ts); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
