package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ReportingQueueProvider selects one of the local give-back sources.
type ReportingQueueProvider string

const (
	ReportingQueueAbuseIPDB ReportingQueueProvider = "abuseipdb"
	ReportingQueueURLhaus   ReportingQueueProvider = "urlhaus"
	ReportingQueueThreatFox ReportingQueueProvider = "threatfox"
)

// ReportingQueueArtifact is the shared confirmed-fetch projection. It still
// requires a provider's classification and policy gate.
type ReportingQueueArtifact URLhausCandidateRow

// ReportingQueueArtifacts reads the provider's candidate pool without invoking
// the legacy lazy schema writers. Open has already applied the normal migrations.
func (s *Store) ReportingQueueArtifacts(ctx context.Context, provider ReportingQueueProvider, now time.Time, activeDays, limit int) ([]ReportingQueueArtifact, error) {
	var where string
	var args []any
	switch provider {
	case ReportingQueueURLhaus:
		where, args = urlhausCandidateWhere, urlhausCandidateArgs(activeDays, now)
	case ReportingQueueThreatFox:
		where = threatfoxCandidateWhere
		args = []any{now.UTC().Add(-time.Duration(activeDays) * 24 * time.Hour).Format(time.RFC3339Nano)}
	default:
		return nil, fmt.Errorf("reporting queue: %s has no artifact pool", provider)
	}
	q := `SELECT a.url, a.sha256, a.size_bytes, a.origin, a.status,
	             a.last_successful_fetch_at, COALESCE(a.local_path,''), COALESCE(a.depth,0)
	      FROM artifacts a` + where + `
	      ORDER BY julianday(a.last_successful_fetch_at) DESC, a.id DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportingQueueArtifact
	for rows.Next() {
		var r ReportingQueueArtifact
		var ts string
		if err := rows.Scan(&r.URL, &r.SHA256, &r.SizeBytes, &r.Origin, &r.Status, &ts, &r.LocalPath, &r.Depth); err != nil {
			return nil, err
		}
		// A timestamp the gate can't parse remains unconfirmed, like the
		// provider candidate reads.
		r.FetchedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReportingQueueReceipt contains only the fields needed to present ledger
// decisions. Provider keys, report comments and enrichment are not involved.
type ReportingQueueReceipt struct {
	Value, Kind, Status string
	At                  time.Time
}

// ReportingQueueReceipts reads a limited history (when values is nil) or does
// primary-key lookups for the exact values in the bounded review pool. Matching
// by value here mirrors dedup; the API still joins receipts by type AND value.
// It deliberately does not run lazy schema repair on this read path.
func (s *Store) ReportingQueueReceipts(ctx context.Context, provider ReportingQueueProvider, limit int, values []string) ([]ReportingQueueReceipt, error) {
	var ledger submissionLedger
	var columns string
	switch provider {
	case ReportingQueueAbuseIPDB:
		columns = "ip,'ip',status,reported_at"
	case ReportingQueueURLhaus:
		ledger, columns = urlhausLedger, "url,'url',status,submitted_at"
	case ReportingQueueThreatFox:
		ledger, columns = threatfoxLedger, "ioc,ioc_type,status,submitted_at"
	default:
		return nil, fmt.Errorf("reporting queue: unknown ledger %s", provider)
	}

	abuse := provider == ReportingQueueAbuseIPDB
	var q string
	var args []any
	if values == nil {
		if abuse {
			// Native AbuseIPDB writes use fixed UTC timestamps. Reading via
			// this index avoids loading or sorting the whole IP ledger. Exact
			// lookups parse historical offset timestamps independently.
			q = "SELECT " + columns + " FROM abuseipdb_reports ORDER BY reported_at DESC,ip ASC LIMIT ?"
			args = []any{limit}
		} else {
			q, args = orderedLedgerQuery(ledger, columns, limit)
		}
	} else {
		if len(values) == 0 {
			return nil, nil
		}
		var table, primary string
		if abuse {
			table, primary = "abuseipdb_reports", "ip"
		} else {
			d := submissionLedgers[ledger]
			table, primary = d.table, d.primary
		}
		q = "SELECT " + columns + " FROM " + table + " WHERE " + primary + " IN (" + strings.Repeat("?,", len(values)-1) + "?)"
		args = make([]any, len(values))
		for i, value := range values {
			args[i] = value
		}
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportingQueueReceipt
	for rows.Next() {
		var r ReportingQueueReceipt
		var ts, key string
		if abuse || values != nil {
			err = rows.Scan(&r.Value, &r.Kind, &r.Status, &ts)
		} else {
			err = rows.Scan(&r.Value, &r.Kind, &r.Status, &ts, &key)
		}
		if err != nil {
			return out, err
		}
		switch {
		case abuse:
			r.At, err = time.Parse(time.RFC3339Nano, ts)
		case values != nil:
			r.At, err = parseLedgerTimestamp(ts)
		default:
			r.At, err = parseLedgerRowTimestamp(ts, key)
		}
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
