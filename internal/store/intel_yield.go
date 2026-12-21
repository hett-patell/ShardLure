package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const IntelYieldSchemaVersion = 1

// Schema 30 added structured Cowrie request and transfer observations.
const firstIntelYieldDatabaseSchema = 30

var errIntelYieldDatabaseSchema = errors.New("intel yield: unsupported sensor database schema; use an existing compatible database or verified backup")

type SevenDayIntelYieldReport struct {
	SchemaVersion   int                `json:"schema_version"`
	StartUTC        time.Time          `json:"start_utc"`
	EndUTCExclusive time.Time          `json:"end_utc_exclusive"`
	Access          IntelYieldAccess   `json:"access"`
	Evidence        IntelYieldEvidence `json:"evidence"`
	Sharing         IntelYieldSharing  `json:"sharing"`
	// File events and connects are both windowed on their own event time.
	// Numerator is events, not number of distinct sessions or a probability.
	ArchivedUploadsPer1000Connections *float64 `json:"archived_uploads_per_1000_connections"`
}

var ErrIntelYieldWindow = errors.New("intel yield: end must be a complete UTC-day boundary between 1970-01-08 and today")

// IntelYieldEndDate validates an exclusive YYYY-MM-DD boundary. Empty defaults
// to this morning in UTC, not the caller's local midnight or a rolling 168h.
func IntelYieldEndDate(value string, now time.Time) (time.Time, error) {
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	end := today
	if value != "" {
		var err error
		end, err = time.Parse(time.DateOnly, value)
		if err != nil || end.Format(time.DateOnly) != value {
			return time.Time{}, ErrIntelYieldWindow
		}
	}
	if end.Before(time.Date(1970, 1, 8, 0, 0, 0, 0, time.UTC)) || end.After(today) {
		return time.Time{}, ErrIntelYieldWindow
	}
	return end, nil
}

// SevenDayIntelYield calculates all sections in one SQLite read transaction.
// Callers rendering a dated report use IntelYieldEndDate to reject future or
// partial days; reject them here too for direct callers.
func (s *Store) SevenDayIntelYield(ctx context.Context, endExclusive time.Time) (SevenDayIntelYieldReport, error) {
	var zero SevenDayIntelYieldReport
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	end := endExclusive.UTC()
	valid, err := IntelYieldEndDate(end.Format(time.DateOnly), time.Now())
	if err != nil || !end.Equal(valid) {
		return zero, ErrIntelYieldWindow
	}
	start := end.AddDate(0, 0, -7)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	// Check in the same read snapshot. A newer ledger schema must not be
	// interpreted as known just because its old table names still exist.
	present, err := snapshotTablePresent(ctx, tx, "schema_migrations")
	if err != nil {
		return zero, err
	}
	if !present {
		return zero, errIntelYieldDatabaseSchema
	}
	var schema int
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version),0) FROM schema_migrations").Scan(&schema); err != nil {
		return zero, err
	}
	if schema < firstIntelYieldDatabaseSchema || schema > latestSchemaVersion {
		return zero, errIntelYieldDatabaseSchema
	}
	r := SevenDayIntelYieldReport{SchemaVersion: IntelYieldSchemaVersion, StartUTC: start, EndUTCExclusive: end}
	if r.Access, err = readIntelYieldAccess(ctx, tx, start, end); err != nil {
		return zero, fmt.Errorf("intel yield access: %w", err)
	}
	if r.Evidence, err = readIntelYieldEvidence(ctx, tx, start, end); err != nil {
		return zero, fmt.Errorf("intel yield evidence: %w", err)
	}
	if r.Sharing, err = readIntelYieldSharing(ctx, tx, start, end); err != nil {
		return zero, fmt.Errorf("intel yield sharing: %w", err)
	}
	if r.Access.ConnectedSessions > 0 {
		for _, row := range r.Evidence.ByKind {
			if row.Kind == "upload" {
				rate := 1000 * float64(row.MatchedReceipts) / float64(r.Access.ConnectedSessions)
				r.ArchivedUploadsPer1000Connections = &rate
				break
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return r, nil
}
