package store

import (
	"context"
	"time"
)

const (
	archiveSignalsScan  = 256
	archiveSignalsLimit = 20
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
 SELECT id FROM artifacts INDEXED BY idx_retained_archive_recent WHERE ` + retainedCowrieArchivePredicate + `
 ORDER BY id DESC LIMIT ?
), classified AS MATERIALIZED (
 SELECT a.id, a.sha256, a.size_bytes,
   CASE WHEN length(CAST(a.created_at AS BLOB))<=64 THEN a.created_at ELSE '' END AS created_at,
   a.id=(SELECT id FROM artifacts INDEXED BY idx_retained_archive_hash
     WHERE sha256=a.sha256 AND ` + retainedCowrieArchivePredicate + ` ORDER BY id LIMIT 1) AS first_hash,
   CASE WHEN e.source='cowrie' AND ` + matchedCowrieEventReceipt + `
     THEN (` + sftpCloseReasonSQL + `)='closed' ELSE 0 END AS closed_sftp
 FROM recent r JOIN artifacts a ON a.id=r.id
 LEFT JOIN events e ON length(CAST(a.url AS BLOB))<=33 AND a.url GLOB 'cowrie-event:*'
   AND e.id=CAST(substr(a.url,14,20) AS INTEGER) AND a.url='cowrie-event:'||e.id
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
