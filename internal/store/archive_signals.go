package store

import (
	"context"
	"time"
)

const (
	archiveSignalsScan  = 256
	archiveSignalsLimit = 20
	// Accepted only from the retained Cowrie archive ledger. A filename, a
	// sensor's expected hash, a pending/rejected fetch or an empty archive isn't
	// proof that bytes were captured. Never open the file just to render a list.
	signalArchivePredicate = researchArchivePredicate + ` AND typeof(sha256)='text' AND length(CAST(sha256 AS BLOB))=64 AND typeof(size_bytes)='integer' AND size_bytes>0`
)

type ArchiveSignal struct {
	ArchivedAt            time.Time
	SHA256                string
	Size                  int64
	ClosedSFTP, FirstHash bool
}

// The archive row ID is a durable insertion sequence, not an event or remote
// file timestamp. First means first retained verified Cowrie archive record for
// this digest, across *all* retained records, not merely this recent page.
// Keep the same eligibility rules in both index predicates and first-ID lookup.
const archiveSignalsSQL = `WITH recent AS MATERIALIZED (
 SELECT id,sha256,size_bytes,CASE WHEN length(CAST(created_at AS BLOB))<=64 THEN created_at ELSE '' END AS created_at,
 CASE WHEN length(CAST(url AS BLOB))<=33 THEN url END AS event_url
 FROM artifacts INDEXED BY idx_archive_signal_recent WHERE ` + signalArchivePredicate + `
 ORDER BY id DESC LIMIT ?
), classified AS MATERIALIZED (
 SELECT r.id,r.sha256,r.size_bytes,r.created_at,
   r.id=(SELECT id FROM artifacts INDEXED BY idx_archive_signal_hash
     WHERE sha256=r.sha256 AND ` + signalArchivePredicate + ` ORDER BY id LIMIT 1) AS first_hash,
   CASE WHEN j.state='archived' AND j.result_sha256=r.sha256 AND j.result_size=r.size_bytes
     AND j.expected_sha256=r.sha256 AND e.source='cowrie' THEN (` + sftpCloseReasonSQL + `)='closed' ELSE 0 END AS closed_sftp
 FROM recent r LEFT JOIN events e ON r.event_url GLOB 'cowrie-event:*'
   AND e.id=CAST(substr(r.event_url,14) AS INTEGER) AND r.event_url='cowrie-event:'||e.id
 LEFT JOIN capture_file_jobs j ON j.event_id=e.id
) SELECT sha256,size_bytes,created_at,first_hash,closed_sftp FROM classified
 WHERE first_hash OR closed_sftp ORDER BY id DESC LIMIT ?`

func (s *Store) RecentArchiveSignals(ctx context.Context) ([]ArchiveSignal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.ensureArtifactsTable(); err != nil {
		return nil, err
	}
	if err := s.ensureFileCaptureTable(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, archiveSignalsSQL, archiveSignalsScan, archiveSignalsLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ArchiveSignal
	for rows.Next() {
		var sig ArchiveSignal
		var ts string
		if err := rows.Scan(&sig.SHA256, &sig.Size, &ts, &sig.FirstHash, &sig.ClosedSFTP); err != nil {
			return nil, err
		}
		when, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || when.IsZero() {
			continue
		}
		sig.ArchivedAt = when.UTC()
		out = append(out, sig)
	}
	return out, rows.Err()
}
