package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"
)

// File rows are grouped by exact Cowrie event time and current job/receipt
// outcome, not the time the worker caught up. Every event has one outcome.
type IntelYieldFileKind struct {
	Kind              string `json:"kind"`
	Events            int64  `json:"events"`
	MatchedReceipts   int64  `json:"matched_receipts"`
	MissingJobs       int64  `json:"missing_jobs"`
	DiscoveryRejected int64  `json:"discovery_rejected"`
	Pending           int64  `json:"pending"`
	RejectedEmpty     int64  `json:"rejected_empty"`
	RejectedOther     int64  `json:"rejected_other"`
	Failed            int64  `json:"failed"`
	UnmatchedArchived int64  `json:"unmatched_archived"`
}

type IntelYieldProtocol struct {
	Protocol     string `json:"protocol"`
	Outcome      string `json:"outcome"`
	Observations int64  `json:"observations"`
}

// IntelYieldOutcomeReason contains fixed vocabulary only. A missing job may
// still be discovered later; not all exceptions are final archive losses.
type IntelYieldOutcomeReason struct {
	Kind    string `json:"kind"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
	Events  int64  `json:"events"`
}

type IntelYieldEvidence struct {
	OutcomeReasons         []IntelYieldOutcomeReason `json:"outcome_reasons"`
	ByKind                 []IntelYieldFileKind      `json:"by_kind"`
	MatchedReceipts        int64                     `json:"matched_receipts"`
	DistinctRetainedHashes int64                     `json:"distinct_retained_hashes"`
	// First-retained uses archive creation time and ALL retained nonempty Cowrie
	// file receipts including directory reconciliations. Independent of event date.
	FirstRetainedHashes    int64                `json:"first_retained_hashes"`
	ArchivedUploadSessions int64                `json:"archived_upload_sessions"`
	MatchedSFTPNormalClose int64                `json:"matched_sftp_normal_close"`
	EmptyUploadTimeout     int64                `json:"empty_upload_timeout"`
	ProtocolObservations   []IntelYieldProtocol `json:"protocol_observations"`
}

var intelYieldFileKinds = [...]string{"upload", "redirect", "stdin", "download", "download_failed", "unknown"}

func readIntelYieldEvidence(ctx context.Context, tx *sql.Tx, start, end time.Time) (IntelYieldEvidence, error) {
	var out IntelYieldEvidence
	ix := make(map[string]int, len(intelYieldFileKinds))
	for i, k := range intelYieldFileKinds {
		ix[k] = i
		out.ByKind = append(out.ByKind, IntelYieldFileKind{Kind: k})
	}
	out.ProtocolObservations = []IntelYieldProtocol{}
	out.OutcomeReasons = []IntelYieldOutcomeReason{}
	// Keep the normal time index on the migrated branch and limit the shrinking
	// legacy index before touching raw JSON or joining capture tables.
	window, args := globalEventTimeBranches("id", &start, "+source='cowrie' AND +kind IN ('file_upload','file_download')", nil)
	args = append(args, formatFixedUTC(end))
	q := `WITH ids AS MATERIALIZED (SELECT id FROM (` + window + `) WHERE exact_ts<?),
 classified AS MATERIALIZED (
 SELECT ` + fileActivityKindSQL + ` AS activity,
  CASE WHEN j.id IS NULL THEN CASE WHEN d.event_id IS NULL THEN 'missing' ELSE 'discovery_rejected' END
   WHEN ` + matchedCowrieEventReceipt + ` THEN 'matched'
   WHEN j.state='archived' THEN 'unmatched'
   WHEN j.state IN ('pending','leased','retry') THEN 'pending'
   WHEN j.state='rejected' THEN CASE WHEN j.reason='empty' THEN 'empty' ELSE 'rejected' END
   WHEN j.state='failed' THEN 'failed' ELSE 'unknown_state' END AS disposition,
  CASE WHEN j.id IS NULL AND length(CAST(d.reason AS BLOB))<=32 THEN d.reason
       WHEN length(CAST(j.reason AS BLOB))<=32 THEN j.reason ELSE '' END AS raw_reason,
  CASE WHEN e.kind='file_upload' THEN NULLIF(e.session_id,'') END AS sid,
  CASE WHEN length(CAST(a.sha256 AS BLOB))=64 THEN a.sha256 END AS hash,` + sftpCloseReasonSQL + ` AS close_reason
 FROM ids JOIN events e ON e.id=ids.id
 LEFT JOIN capture_file_jobs j ON j.event_id=e.id LEFT JOIN capture_discovery_errors d ON d.event_id=e.id
 LEFT JOIN artifacts a ON a.url='cowrie-event:'||e.id AND a.fetch_epoch=0
)
SELECT activity,disposition,CASE
 WHEN disposition='missing' THEN 'no_capture_job'
 WHEN disposition='unmatched' THEN 'archive_receipt_not_matched'
 WHEN disposition IN ('empty','rejected','failed','discovery_rejected') THEN CASE
   WHEN raw_reason IN ('invalid_timestamp','invalid_source','invalid_hash','invalid_metadata','missing_source','hash_mismatch',
    'source_changed','too_large','empty','read_failure','write_failure','canceled','lease_expired','attempts_exhausted','too_many_urls')
    THEN raw_reason ELSE 'unspecified' END ELSE '' END AS safe_reason,COUNT(*),0,0,0 FROM classified GROUP BY 1,2,3
UNION ALL
SELECT 'total','','',COUNT(DISTINCT hash) FILTER(WHERE disposition='matched'),
 COUNT(DISTINCT sid) FILTER(WHERE activity='upload' AND disposition='matched'),
 COUNT(*) FILTER(WHERE activity='upload' AND disposition='matched' AND close_reason='closed'),
 COUNT(*) FILTER(WHERE activity='upload' AND disposition='empty' AND close_reason IN ('session_timeout','idle_timeout','hard_timeout')) FROM classified`
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var kind, status, reason string
		var count, sessions, normal, timeout int64
		if err := rows.Scan(&kind, &status, &reason, &count, &sessions, &normal, &timeout); err != nil {
			rows.Close()
			return out, err
		}
		if kind == "total" {
			out.DistinctRetainedHashes = count
			out.ArchivedUploadSessions = sessions
			out.MatchedSFTPNormalClose = normal
			out.EmptyUploadTimeout = timeout
			continue
		}
		i, ok := ix[kind]
		if !ok {
			rows.Close()
			return out, errors.New("unrecognized Cowrie file activity")
		}
		if reason != "" {
			out.OutcomeReasons = append(out.OutcomeReasons, IntelYieldOutcomeReason{Kind: kind, Outcome: status, Reason: reason, Events: count})
		}
		r := &out.ByKind[i]
		r.Events += count
		switch status {
		case "missing":
			r.MissingJobs += count
		case "discovery_rejected":
			r.DiscoveryRejected += count
		case "matched":
			r.MatchedReceipts += count
			out.MatchedReceipts += count
		case "unmatched":
			r.UnmatchedArchived += count
		case "pending":
			r.Pending += count
		case "empty":
			r.RejectedEmpty += count
		case "rejected":
			r.RejectedOther += count
		case "failed":
			r.Failed += count
		default:
			rows.Close()
			return out, errors.New("unrecognized capture job state")
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	sort.Slice(out.OutcomeReasons, func(i, j int) bool {
		a, b := out.OutcomeReasons[i], out.OutcomeReasons[j]
		if a.Events != b.Events {
			return a.Events > b.Events
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Outcome != b.Outcome {
			return a.Outcome < b.Outcome
		}
		return a.Reason < b.Reason
	})
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ("+firstRetainedCowrieArchivesSQL+")",
		firstRetainedArchiveArgs(start, end)...).Scan(&out.FirstRetainedHashes); err != nil {
		return out, err
	}
	// Only allow typed enum pairs out of the store. Declared/received counts,
	// paths, URLs, digests, session identifiers and raw content stay inside.
	const protocols = `SELECT value, ` + researchTransferDisplayOutcome + `, COUNT(*) FROM research_sensor_evidence
 WHERE kind='transfer' AND ts>=? AND ts<? AND ((value='scp' AND outcome IN ('length_matched','partial','write_error'))
 OR (value='sftp' AND outcome IN ('closed_unknown','quota','write_error'))) GROUP BY 1,2 ORDER BY 1,2`
	rows, err = tx.QueryContext(ctx, protocols, captureTime(start), captureTime(end))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var p IntelYieldProtocol
		if err := rows.Scan(&p.Protocol, &p.Outcome, &p.Observations); err != nil {
			return out, err
		}
		out.ProtocolObservations = append(out.ProtocolObservations, p)
	}
	return out, rows.Err()
}
