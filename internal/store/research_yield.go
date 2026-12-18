package store

import (
	"context"
	"fmt"
	"time"
)

// ArchiveSample is a Cowrie archive record, not a verdict about the bytes.
// The reader opens only the canonical content-addressed file under its root.
type ArchiveSample struct {
	SHA256    string
	Size      int64
	Archived  time.Time
	Direction PayloadTransferDirection // exact retained event links, not protocol attribution
}

const researchArchivePredicate = `origin='cowrie_file_download' AND status='fetched'
AND local_path<>'' AND length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'`

// ResearchArchiveSamples returns newest distinct Cowrie archive hashes by
// archive time. One extra result lets the caller report a bounded sample.
func (s *Store) ResearchArchiveSamples(ctx context.Context, since, until time.Time, limit int) ([]ArchiveSample, error) {
	// Limit the sample before consulting events.raw. Include every exact
	// link in the archive window for those hashes, not just the newest row.
	rows, err := s.db.QueryContext(ctx, `WITH eligible AS MATERIALIZED (
  SELECT id,sha256,size_bytes,created_at,url
  FROM artifacts INDEXED BY idx_artifacts_created
  WHERE created_at>=? AND created_at<? AND `+researchArchivePredicate+`
), recent AS (
  SELECT sha256,size_bytes,created_at,id,
    ROW_NUMBER() OVER (PARTITION BY sha256 ORDER BY created_at DESC,id DESC) AS rank
  FROM eligible
), sample AS MATERIALIZED (
  SELECT sha256,size_bytes,created_at,id FROM recent
  WHERE rank=1 ORDER BY created_at DESC,id DESC LIMIT ?
), linked AS MATERIALIZED (
  SELECT a.sha256,`+fileActivityKindSQL+` AS activity
  FROM eligible a LEFT JOIN events e
    ON a.url GLOB 'cowrie-event:*' AND e.id=CAST(substr(a.url,14) AS INTEGER)
    AND a.url='cowrie-event:'||e.id
  WHERE a.sha256 IN (SELECT sha256 FROM sample)
)
SELECT s.sha256,s.size_bytes,s.created_at,`+payloadActivityCountsSQL+`
FROM sample s JOIN linked l ON l.sha256=s.sha256
GROUP BY s.sha256 ORDER BY s.created_at DESC,s.id DESC`, captureTime(since), captureTime(until), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ArchiveSample
	for rows.Next() {
		var row ArchiveSample
		var raw string
		d := &row.Direction
		if err := rows.Scan(&row.SHA256, &row.Size, &raw, &d.Uploads, &d.Downloads, &d.Redirects, &d.Stdin); err != nil {
			return nil, err
		}
		if row.Archived, err = parseTime(raw); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ResearchUploadCount describes either a wire observation (Protocol set) or
// the current archive job for a retained upload event (Protocol empty).
// These populations cannot be joined by order, byte count, or session alone.
type ResearchUploadCount struct {
	Day, Protocol, Outcome, Reason string
	Count                          int
}

// ResearchUploadDiagnostics groups the exact half-open window by UTC day.
// Zero observations produce no row; this is not a collection coverage claim.
func (s *Store) ResearchUploadDiagnostics(ctx context.Context, since, until time.Time) ([]ResearchUploadCount, error) {
	query, args := researchUploadDiagnosticsQuery(since, until)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResearchUploadCount
	for rows.Next() {
		var count ResearchUploadCount
		if err := rows.Scan(&count.Day, &count.Protocol, &count.Outcome, &count.Reason, &count.Count); err != nil {
			return nil, err
		}
		out = append(out, count)
	}
	return out, rows.Err()
}

func researchUploadDiagnosticsQuery(since, until time.Time) (string, []any) {
	// A report week can contain tens of thousands of ordinary login events but
	// only a handful of uploads. Keep kind indexable so the native branch
	// seeks (file_upload, time range); the legacy branch still uses its
	// partial index and exact timestamp parser.
	uploads, args := globalEventTimeBranches("id", &since, "+source='cowrie' AND kind='file_upload'", nil)
	args = append(args, formatFixedUTC(until), formatFixedUTC(since), formatFixedUTC(until))
	return `WITH uploads AS (` + uploads + `)
SELECT substr(exact_ts,1,10) AS day, '' AS protocol,
  COALESCE(j.state,CASE WHEN d.event_id IS NULL THEN 'no job' ELSE 'discovery rejected' END) AS state,
  COALESCE(j.reason,d.reason,'') AS reason, COUNT(*)
FROM uploads u
LEFT JOIN capture_file_jobs j ON j.event_id=u.id
LEFT JOIN capture_discovery_errors d ON d.event_id=u.id
WHERE exact_ts<?
GROUP BY 1,3,4
UNION ALL
SELECT substr(ts,1,10), value, ` + researchTransferDisplayOutcome + `, '', COUNT(*)
FROM research_sensor_evidence
WHERE ts>=? AND ts<? AND kind='transfer'
GROUP BY substr(ts,1,10),value,` + researchTransferDisplayOutcome + `
ORDER BY 1 DESC,2,3,4`, args
}

// ResearchHourYield contains aggregate evidence counts, never identifiers.
// Receipts are counted only for confirmed new contributions, separately by
// provider. Archive counts alone do not establish completeness or novelty.
type ResearchHourYield struct {
	Start                                        time.Time
	NewArchiveHashes, Bazaar, URLhaus, ThreatFox int64
}

// ResearchHourYieldBetween assigns each hash to its first retained Cowrie
// archive timestamp so selecting overlapping covered hours cannot count it
// again. Provider ledgers already store one row per indicator; the recorded
// acceptance time assigns it to an hour independently of archive time.
func (s *Store) ResearchHourYieldBetween(ctx context.Context, since, until time.Time) ([]ResearchHourYield, error) {
	if !until.After(since) || until.Sub(since) > ResearchCoverageMaxWindow {
		return nil, ErrResearchCoverageWindow
	}
	archive := `SELECT substr(first_archive,1,13) AS hour,COUNT(*) AS new_archive,0 AS bazaar,0 AS urlhaus,0 AS threatfox FROM (
  SELECT sha256, MIN(created_at) AS first_archive
  FROM artifacts WHERE created_at>=?1 AND created_at<?2 AND ` + researchArchivePredicate + `
  GROUP BY sha256
) a WHERE NOT EXISTS (
 SELECT 1 FROM artifacts WHERE sha256=a.sha256 AND created_at<?1 AND ` + researchArchivePredicate + `
) GROUP BY hour`
	ledger := func(id submissionLedger, verdict, fields string) string {
		d := submissionLedgers[id]
		return `SELECT substr(mark,1,13),` + fields + ` FROM (
 SELECT ` + d.key + ` AS mark FROM ` + d.table + ` WHERE ` + d.key + `>=?1 AND ` + d.key + `<?2 AND ` + verdict + `
 UNION ALL SELECT shardlure_time_key(` + d.timestamp + `) AS mark FROM ` + d.table + ` WHERE ` + d.key + ` IS NULL AND ` + verdict + `
 AND shardlure_time_key(` + d.timestamp + `)>=?1 AND shardlure_time_key(` + d.timestamp + `)<?2
) GROUP BY 1`
	}
	rows, err := s.db.QueryContext(ctx, `SELECT hour,SUM(new_archive),SUM(bazaar),SUM(urlhaus),SUM(threatfox) FROM (`+archive+
		` UNION ALL `+ledger(bazaarLedger, `response_status='inserted'`, `0,COUNT(*),0,0`)+
		` UNION ALL `+ledger(urlhausLedger, `status IN ('ok','submitted')`, `0,0,COUNT(*),0`)+
		` UNION ALL `+ledger(threatfoxLedger, `status IN ('ok','submitted')`, `0,0,0,COUNT(*)`)+
		`) GROUP BY hour ORDER BY hour`, captureTime(since), captureTime(until))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResearchHourYield
	for rows.Next() {
		var item ResearchHourYield
		var hour string
		if err := rows.Scan(&hour, &item.NewArchiveHashes, &item.Bazaar, &item.URLhaus, &item.ThreatFox); err != nil {
			return nil, err
		}
		if item.Start, err = time.Parse("2006-01-02T15", hour); err != nil {
			return nil, fmt.Errorf("research yield hour: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
