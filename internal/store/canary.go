package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"
)

// CanaryHit contains only a validated kind, operator-selected labels and times.
// TriggeredAt denotes the provider report time or local AI-key observation time,
// not evidence of a particular person, SSH session or successful transaction.
type CanaryHit struct {
	Kind        string    `json:"kind"`
	Sensor      string    `json:"sensor"`
	Decoy       string    `json:"decoy"`
	TriggeredAt time.Time `json:"triggeredAt"`
	ReceivedAt  time.Time `json:"receivedAt"`
}

const maxCanaryReceipts = 1000

var canaryLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._ -]{0,62}[A-Za-z0-9])?$`)
var errInvalidCanaryReceipt = errors.New("invalid canary receipt")

// Optional operational ledger: unused sensors incur no DDL, even on a dashboard
// read. Only the digest of the provider identity is retained, never the token
// itself, the callback secret, source metadata, the full body, or any URL.
const canaryKindColumn = `kind TEXT NOT NULL DEFAULT 'http' CHECK(kind IN ('http','dns','mcp','credit_card','decoy_ai'))`

const canarySchema = `CREATE TABLE IF NOT EXISTS canary_receipts (
    id INTEGER PRIMARY KEY,
    digest BLOB NOT NULL UNIQUE CHECK(typeof(digest)='blob' AND length(digest)=32),
    sensor TEXT NOT NULL,
    decoy TEXT NOT NULL,
    triggered_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    ` + canaryKindColumn + `
);
CREATE INDEX IF NOT EXISTS idx_canary_receipts_recent ON canary_receipts(received_at DESC, id DESC);`

func validCanaryTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

func validCanaryKind(kind string) bool {
	switch kind {
	case "http", "dns", "mcp", "credit_card", "decoy_ai":
		return true
	}
	return false
}

func validCanaryLabels(kind, sensor, decoy string) bool {
	// Numeric labels are unnecessary for a card alert and could otherwise
	// persist or render a card number, expiry or security code by mistake.
	return canaryLabel.MatchString(sensor) && canaryLabel.MatchString(decoy) &&
		(kind != "credit_card" || (!strings.ContainsAny(sensor, "0123456789") && !strings.ContainsAny(decoy, "0123456789")))
}

// RecordCanaryHit preserves the original write API and digest for HTTP receipts.
func (s *Store) RecordCanaryHit(ctx context.Context, digest [32]byte, sensor, decoy string, triggeredAt, receivedAt time.Time) error {
	return s.RecordTypedCanaryHit(ctx, "http", digest, sensor, decoy, triggeredAt, receivedAt)
}

// RecordTypedCanaryHit deduplicates per kind, with a shared bound for every kind.
// Retrying a retained receipt never changes its labels or time.
func (s *Store) RecordTypedCanaryHit(ctx context.Context, kind string, digest [32]byte, sensor, decoy string, triggeredAt, receivedAt time.Time) error {
	if !validCanaryKind(kind) || !validCanaryLabels(kind, sensor, decoy) || !validCanaryTime(triggeredAt) || !validCanaryTime(receivedAt) {
		return errInvalidCanaryReceipt
	}
	if kind != "http" {
		// Preserve the old HTTP digest byte-for-byte for rolling upgrades.
		// Other sources can supply the same opaque identity independently.
		h := sha256.New()
		h.Write([]byte("shardlure.receipt.v1\x00" + kind + "\x00"))
		h.Write(digest[:])
		copy(digest[:], h.Sum(nil))
	}
	err := s.WithTxContext(ctx, func(tx *sql.Tx) error {
		if !s.canaryTableReady.Load() {
			// Acquire SQLite's writer slot before inspecting the schema. A
			// no-op DML prevents two processes reading the old column list
			// and then racing to upgrade deferred transactions.
			if _, err := tx.ExecContext(ctx, "UPDATE schema_migrations SET version=version WHERE 0;"+canarySchema); err != nil {
				return err
			}
			has, err := canaryKindPresent(ctx, tx)
			if err != nil {
				return err
			}
			if !has {
				// The default lets older binaries keep inserting HTTP receipts.
				if _, err := tx.ExecContext(ctx, "ALTER TABLE canary_receipts ADD COLUMN "+canaryKindColumn); err != nil {
					return err
				}
			}
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO canary_receipts(kind,digest,sensor,decoy,triggered_at,received_at)
            VALUES(?,?,?,?,?,?) ON CONFLICT(digest) DO NOTHING`, kind, digest[:], sensor, decoy, formatFixedUTC(triggeredAt), formatFixedUTC(receivedAt))
		if err != nil {
			return err
		}
		inserted, err := result.RowsAffected()
		if err != nil || inserted == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM canary_receipts WHERE (received_at,id) <= (
            SELECT received_at,id FROM canary_receipts ORDER BY received_at DESC, id DESC LIMIT 1 OFFSET ?
        )`, maxCanaryReceipts)
		return err
	})
	// Do not poison the process cache on cancellation/rollback; other
	// processes may also record to the same optional ledger.
	if err == nil {
		s.canaryTableReady.Store(true)
	}
	return err
}

// A read-only probe shared by migration and the legacy dashboard path.
func canaryKindPresent(ctx context.Context, q snapshotQueryer) (bool, error) {
	var has bool
	err := q.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pragma_table_info('canary_receipts') WHERE name='kind')").Scan(&has)
	return has, err
}

// RecentCanaryHits returns an empty array without creating schema when the
// sensor has never received a notification. Results are ordered by receipt
// time, independent of untrusted provider clocks; insertion id breaks ties.
func (s *Store) RecentCanaryHits(ctx context.Context, limit int) ([]CanaryHit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	q := snapshotQueryer(s.db)
	kindProjection := "kind"
	if !s.canaryTableReady.Load() {
		// A single snapshot prevents an old reader from labelling newly
		// migrated typed rows as HTTP between its probe and SELECT.
		tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		q = tx
		ok, err := snapshotTablePresent(ctx, q, "canary_receipts")
		if err != nil {
			return nil, err
		}
		if !ok {
			return []CanaryHit{}, nil
		}
		has, err := canaryKindPresent(ctx, q)
		if err != nil {
			return nil, err
		}
		if has {
			s.canaryTableReady.Store(true)
		} else {
			kindProjection = "'http'"
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT `+kindProjection+`,sensor,decoy,triggered_at,received_at FROM canary_receipts ORDER BY received_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CanaryHit, 0, limit)
	for rows.Next() {
		var item CanaryHit
		var triggered, received string
		if err := rows.Scan(&item.Kind, &item.Sensor, &item.Decoy, &triggered, &received); err != nil {
			return nil, err
		}
		// Fail closed on corrupt/hand-edited records; never emit arbitrary DB
		// strings into the dashboard or retain them in parse errors.
		if !validCanaryKind(item.Kind) || !validCanaryLabels(item.Kind, item.Sensor, item.Decoy) {
			return nil, errInvalidCanaryReceipt
		}
		if item.TriggeredAt, err = time.Parse(time.RFC3339Nano, triggered); err != nil || triggered != formatFixedUTC(item.TriggeredAt) {
			return nil, errInvalidCanaryReceipt
		}
		if item.ReceivedAt, err = time.Parse(time.RFC3339Nano, received); err != nil || received != formatFixedUTC(item.ReceivedAt) {
			return nil, errInvalidCanaryReceipt
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
