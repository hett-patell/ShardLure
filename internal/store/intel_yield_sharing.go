package store

import (
	"context"
	"database/sql"
	"time"
)

// IntelYieldSharing exposes only aggregate, recorded evidence. A confirmed
// provider receipt is not a local analyst's malware disposition.
type IntelYieldSharing struct {
	FailedAttempts          *int64               `json:"failed_attempts"` // Network and provider failures generally do not enter the dedup ledgers.
	AnalystConfirmedMalware *int64               `json:"analyst_confirmed_malware"`
	AnalystVerdictNote      string               `json:"analyst_verdict_note"`
	LedgerScope             string               `json:"ledger_scope"`
	Providers               []IntelYieldProvider `json:"providers"`
}

type IntelYieldProvider struct {
	Provider  string                   `json:"provider"`
	Available bool                     `json:"available"`
	Counts    *IntelYieldReceiptCounts `json:"counts"`
	Reason    string                   `json:"reason,omitempty"`
}

type IntelYieldReceiptCounts struct {
	Accepted     int64 `json:"accepted"`
	Duplicates   int64 `json:"duplicates"`
	Unclassified int64 `json:"unclassified"`
}

// Frozen SQL fragments; neither an identifier nor a comparison value is taken
// from an operator or a ledger row. Only a small numeric class leaves SQLite,
// never an IOC, URL, hash, provider response, or unrecognised status string.
var yieldProviderLedgers = [...]struct {
	ledger   submissionLedger
	name     string
	classSQL string
}{
	{bazaarLedger, "malwarebazaar", "CASE response_status WHEN 'inserted' THEN 1 WHEN 'file_already_known' THEN 2 ELSE 0 END"},
	{urlhausLedger, "urlhaus", "CASE WHEN status IN ('ok','submitted') THEN 1 WHEN status IN ('" + URLhausStatusAlreadyListed + "','" + URLhausStatusAlreadyQueued + "') THEN 2 ELSE 0 END"},
	{threatfoxLedger, "threatfox", "CASE WHEN status IN ('ok','submitted') THEN 1 WHEN status='duplicate' THEN 2 ELSE 0 END"},
}

func readIntelYieldSharing(ctx context.Context, tx *sql.Tx, start, end time.Time) (IntelYieldSharing, error) {
	out := IntelYieldSharing{
		AnalystVerdictNote: "Not recorded: there is no dated analyst malware disposition. Cached vendor detections, family aliases and provider receipts do not establish one.",
		LedgerScope:        "Latest local record per distinct hash (MalwareBazaar), URL (URLhaus) or IOC (ThreatFox), by receipt time. Not a history of attempts or attribution to this window's captures. Network failures and rejected attempts are not reliably recorded.",
		Providers:          make([]IntelYieldProvider, 0, len(yieldProviderLedgers)),
	}
	for _, p := range yieldProviderLedgers {
		row, err := readIntelYieldReceiptCounts(ctx, tx, p.ledger, p.classSQL, start, end)
		if err != nil {
			return IntelYieldSharing{}, err
		}
		row.Provider = p.name
		out.Providers = append(out.Providers, row)
	}
	return out, nil
}

func readIntelYieldReceiptCounts(ctx context.Context, tx *sql.Tx, ledger submissionLedger, classSQL string, start, end time.Time) (IntelYieldProvider, error) {
	d := submissionLedgers[ledger]
	present, err := snapshotTablePresent(ctx, tx, d.table)
	if err != nil {
		return IntelYieldProvider{}, err
	}
	if !present {
		return IntelYieldProvider{Reason: "Local provider ledger is absent."}, nil
	}

	// Most databases have exact keys: read only the indexed window plus the
	// shrinking set of legacy rows. Raw RFC3339 text with offsets or optional
	// fractions cannot be filtered lexically. On old read-only snapshots the
	// key column itself may not exist: inspect it rather than invoking ensure*.
	var hasKey bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)", d.table, d.key).Scan(&hasKey); err != nil {
		return IntelYieldProvider{}, err
	}
	query := "SELECT " + d.timestamp + ",NULL," + classSQL + " FROM " + d.table
	var args []any
	if hasKey {
		query = "SELECT " + d.timestamp + "," + d.key + "," + classSQL + " FROM " + d.table + " WHERE " + d.key + ">=? AND " + d.key + "<? UNION ALL " + query + " WHERE " + d.key + " IS NULL"
		args = []any{formatFixedUTC(start), formatFixedUTC(end)}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return IntelYieldProvider{}, err
	}
	defer rows.Close()
	var counts IntelYieldReceiptCounts
	for rows.Next() {
		var raw string
		var key sql.NullString
		var class int
		if err := rows.Scan(&raw, &key, &class); err != nil {
			return IntelYieldProvider{}, err
		}
		var when time.Time
		if key.Valid {
			when, err = parseLedgerRowTimestamp(raw, key.String)
		} else {
			when, err = parseLedgerTimestamp(raw)
		}
		if err != nil {
			// A malformed timestamp cannot safely be included OR excluded.
			// Preserve the other providers and never publish partial counts.
			return IntelYieldProvider{Reason: "A local receipt timestamp cannot be assigned to a window."}, nil
		}
		if when.Before(start) || !when.Before(end) {
			continue
		}
		switch class {
		case 1:
			counts.Accepted++
		case 2:
			counts.Duplicates++
		default:
			counts.Unclassified++
		}
	}
	if err := rows.Err(); err != nil {
		return IntelYieldProvider{}, err
	}
	return IntelYieldProvider{Available: true, Counts: &counts}, nil
}
