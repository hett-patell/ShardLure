package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

const commandWindowNative = ` FROM events INDEXED BY idx_events_cmd_ts WHERE command IS NOT NULL AND command != '' AND ts_unix_ns IS NOT NULL AND ts>=?`
const commandWindowLegacy = ` FROM events INDEXED BY idx_events_legacy_ts WHERE ts_unix_ns IS NULL AND command IS NOT NULL AND command != '' AND ` + legacyEventTimeSQL + `>=?`

// CommandWindow returns the newest command-bearing events and their exact
// window population in one snapshot. Only fields used by command analytics
// are loaded. The limit counts commands, not unrelated connections or logins.
func (s *Store) CommandWindow(ctx context.Context, since time.Time, limit int) ([]*models.Event, int, error) {
	if limit <= 0 {
		limit = defaultWindowEventCap
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	cutoff := formatFixedUTC(since)
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*)`+commandWindowNative+`)+(SELECT COUNT(*)`+commandWindowLegacy+`)`, cutoff, cutoff).Scan(&total); err != nil {
		return nil, 0, err
	}
	const cols = `id, kind, command, COALESCE(actor_id,'')`
	rows, err := tx.QueryContext(ctx, `SELECT * FROM (SELECT `+cols+`, ts AS exact_ts`+commandWindowNative+` ORDER BY ts DESC, id DESC LIMIT ?)
UNION ALL SELECT `+cols+`, `+legacyEventTimeSQL+` AS exact_ts`+commandWindowLegacy+`
ORDER BY exact_ts DESC, id DESC LIMIT ?`, cutoff, limit, cutoff, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	events := make([]*models.Event, 0, min(total, limit))
	for rows.Next() {
		e := new(models.Event)
		var ts string
		if err := rows.Scan(&e.ID, &e.Kind, &e.Command, &e.ActorID, &ts); err != nil {
			return nil, 0, err
		}
		e.TS, err = time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, 0, err
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return events, total, tx.Commit()
}
