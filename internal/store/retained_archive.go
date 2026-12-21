package store

import "time"

// Both the event capture worker and Cowrie directory reconciliation can record
// locally retained bytes. Rotated (nonzero epoch) and remote-fetch artifacts
// are not independent Cowrie receipts. Use this same predicate for both sides
// of every first-retained lookup and for the sequence-based partial indexes.
// Keep it ordinary SQLite so external maintenance needs no custom functions.
const retainedCowrieArchivePredicate = `origin IN ('cowrie_file_download','cowrie_download')
 AND fetch_epoch=0 AND status='fetched' AND typeof(local_path)='text' AND local_path<>''
 AND typeof(sha256)='text' AND length(sha256)=64 AND length(CAST(sha256 AS BLOB))=64
 AND sha256 NOT GLOB '*[^0-9a-f]*' AND typeof(size_bytes)='integer' AND size_bytes>0`

// First retained by archive TIME. Bound the outer read through the creation
// index, group only the requested window and probe earlier receipts by digest.
// ±24h covers all RFC3339 offsets; the final UTC keys preserve nanoseconds.
// Use indexes present on older read-only report databases (no migration).
const firstRetainedCowrieArchivesSQL = `WITH candidates AS MATERIALIZED (
 SELECT sha256, MIN(shardlure_time_key(created_at)) AS first_at
 FROM artifacts INDEXED BY idx_artifacts_created
 WHERE created_at>=?3 AND created_at<?4 AND ` + retainedCowrieArchivePredicate + `
 AND shardlure_time_key(created_at)>=?1 AND shardlure_time_key(created_at)<?2
 GROUP BY sha256
)
SELECT sha256, first_at FROM candidates c WHERE NOT EXISTS (
 SELECT 1 FROM artifacts old INDEXED BY idx_artifacts_sha256 WHERE old.sha256=c.sha256
 AND old.created_at<?5 AND ` + retainedCowrieArchivePredicate + ` AND shardlure_time_key(old.created_at)<?1
)`

func firstRetainedArchiveArgs(start, end time.Time) []any {
	start, end = start.UTC(), end.UTC()
	return []any{captureTime(start), captureTime(end), activityRangePrefix(start.Add(-24 * time.Hour)),
		activityRangePrefix(end.Add(24 * time.Hour)), activityRangePrefix(start.Add(24 * time.Hour))}
}

// A stronger claim than locally retained bytes: an exact Cowrie file event,
// its current job and its canonical epoch-zero artifact agree. Join j by
// event_id and a by 'cowrie-event:'||e.id (or the exact inverse in alerts).
// Accept uppercase in the reported event digest, not in the archive ledger.
const matchedCowrieEventReceipt = `j.state='archived'
 AND typeof(e.sha256)='text' AND length(CAST(e.sha256 AS BLOB))=64
 AND lower(e.sha256)=a.sha256 AND j.expected_sha256=a.sha256 AND j.result_sha256=a.sha256
 AND typeof(a.sha256)='text' AND length(CAST(a.sha256 AS BLOB))=64 AND length(a.sha256)=64 AND a.sha256 NOT GLOB '*[^0-9a-f]*'
 AND typeof(a.size_bytes)='integer' AND a.size_bytes>0 AND typeof(j.result_size)='integer' AND j.result_size=a.size_bytes
 AND a.fetch_epoch=0 AND a.origin='cowrie_file_download' AND a.status='fetched'
 AND typeof(a.local_path)='text' AND a.local_path<>'' AND j.result_path=a.local_path`
