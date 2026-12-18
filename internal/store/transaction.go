package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// WithTxContext also bounds admission to the single writer. Cancelling only
// SQLite after an uninterruptible mutex wait would still hang startup/shutdown.
func (s *Store) WithTxContext(ctx context.Context, fn func(*sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.writeMu.TryLock() {
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-tick.C:
			}
			if s.writeMu.TryLock() {
				break
			}
		}
	}
	defer s.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err = tx.Commit()
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (s *Store) WithTx(fn func(*sql.Tx) error) error {
	// Serialize write transactions (single SQLite writer) while leaving reads
	// concurrent. Held for the whole tx so the begin→commit window can't race
	// another writer's lock acquisition.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ReplaceSourceEventsAndActorsAgg is the aggregate-aware replacement for the
// older ReplaceSourceEventsAndActors. It accepts pre-computed per-IP and
// per-user roll-ups from the builder so persistence does NOT scan events a
// second time (was O(N) per actor in addition to the builder's O(N)).
func (s *Store) ReplaceSourceEventsAndActorsAgg(source models.Source, events []*models.Event, actors []*models.AggregatedActor) error {
	return s.WithTx(func(tx *sql.Tx) error {
		if err := clearSourceTx(tx, source); err != nil {
			return err
		}
		for _, e := range events {
			if err := insertEvent(tx, e); err != nil {
				return err
			}
		}
		return writeActorsTx(tx, actors)
	})
}

// AppendEventsAndReplaceActorsAgg inserts fresh events and rewrites all
// per-source actor rows using aggregate stats from the builder.
func (s *Store) AppendEventsAndReplaceActorsAgg(source models.Source, fresh []*models.Event, actors []*models.AggregatedActor) error {
	return s.WithTx(func(tx *sql.Tx) error {
		for _, e := range fresh {
			if err := insertEvent(tx, e); err != nil {
				return err
			}
		}
		if err := deleteActorsTx(tx, source); err != nil {
			return err
		}
		return writeActorsTx(tx, actors)
	})
}

// AppendEventsAndUpsertActorsAgg inserts fresh events and upserts ONLY the
// supplied (touched) actors — it does not delete and rewrite every actor of
// the source. This is the incremental counterpart to
// AppendEventsAndReplaceActorsAgg: the caller re-aggregates just the actors the
// fresh batch touched (from their full event history) and passes them here, so
// a live ingest tick costs O(events-touched-this-tick) instead of O(all
// history). Untouched actors are left exactly as they were.
//
// Because each upserted actor was rebuilt from its complete event set, the
// actor row's totals are authoritative; but its actor_ips / actor_users child
// rows are upserted, not replaced, so stale child rows from a previous
// aggregation could linger if a user/IP somehow disappeared from an actor's
// history (which does not happen on append-only ingest). To stay correct under
// arbitrary rebuilds we clear the touched actors' child rows first, then
// rewrite them from the fresh aggregate.
func (s *Store) AppendEventsAndUpsertActorsAgg(fresh []*models.Event, actors []*models.AggregatedActor) error {
	return s.AppendEventsAndUpsertActorsAggContext(context.Background(), fresh, actors)
}
func (s *Store) AppendEventsAndUpsertActorsAggContext(ctx context.Context, fresh []*models.Event, actors []*models.AggregatedActor) error {
	return s.appendEventsAndUpsertActorsAggContext(ctx, fresh, actors, nil)
}

// AppendCowriePage commits events, actor aggregates and one file position
// atomically. A second reader of the same file cannot commit from a stale
// position, including across processes or after an explicit source replace.
func (s *Store) AppendCowriePage(ctx context.Context, fresh []*models.Event, actors []*models.AggregatedActor, previous *IngestState, next IngestState) error {
	return s.appendEventsAndUpsertActorsAggContext(ctx, fresh, actors, func(tx *sql.Tx) error {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		var result sql.Result
		var err error
		if previous == nil {
			result, err = tx.ExecContext(ctx, `INSERT INTO ingest_state (source,path,inode,offset,head_sig,updated_at)
VALUES (?,?,?,?,?,?) ON CONFLICT(source,path) DO NOTHING`,
				models.SourceCowrie, next.Path, int64(next.Inode), next.Offset, next.HeadSig, now)
		} else {
			result, err = tx.ExecContext(ctx, `UPDATE ingest_state SET inode=?,offset=?,head_sig=?,updated_at=?
WHERE source=? AND path=? AND inode=? AND offset=? AND COALESCE(head_sig,'')=?`,
				int64(next.Inode), next.Offset, next.HeadSig, now, models.SourceCowrie, next.Path,
				int64(previous.Inode), previous.Offset, previous.HeadSig)
		}
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return errors.New("Cowrie file position changed during ingest")
		}
		return nil
	})
}

func (s *Store) appendEventsAndUpsertActorsAggContext(ctx context.Context, fresh []*models.Event, actors []*models.AggregatedActor, checkpoint func(*sql.Tx) error) error {
	err := s.WithTxContext(ctx, func(tx *sql.Tx) error {
		if checkpoint != nil {
			if err := checkpoint(tx); err != nil {
				return err
			}
		}
		for _, e := range fresh {
			if err := insertEvent(tx, e); err != nil {
				return err
			}
		}
		for _, agg := range actors {
			if err := deleteActorChildrenTx(tx, agg.Actor.ID); err != nil {
				return err
			}
		}
		return writeActorsTx(tx, actors)
	})
	for _, source := range []models.Source{models.SourceCowrie, models.SourceJournal} {
		n := 0
		for _, event := range fresh {
			if event != nil && event.Source == source {
				n++
			}
		}
		if n > 0 {
			s.observeIngest(source, n, err)
		}
	}
	return err
}

// deleteActorChildrenTx removes the actor_ips / actor_users rows for a single
// actor so they can be rewritten from a fresh aggregate without leaving stale
// child rows. The actor row itself is upserted (not deleted) by writeActorsTx.
func deleteActorChildrenTx(tx *sql.Tx, actorID string) error {
	if _, err := tx.Exec("DELETE FROM actor_ips WHERE actor_id=?", actorID); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM actor_users WHERE actor_id=?", actorID)
	return err
}

func writeActorsTx(tx *sql.Tx, actors []*models.AggregatedActor) error {
	for _, agg := range actors {
		a := agg.Actor
		var existed bool
		if a.Source == models.SourceJournal {
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM actors WHERE id=?)", a.ID).Scan(&existed); err != nil {
				return err
			}
		}
		if err := upsertActor(tx, a); err != nil {
			return err
		}
		if a.Source == models.SourceJournal && a.DerivedCurrent && !existed {
			if _, err := tx.Exec("UPDATE journal_summaries SET status='pending' WHERE actor_id=?", a.ID); err != nil {
				return err
			}
		}
		for ip, st := range agg.IPs {
			if err := upsertActorIP(tx, a.ID, ip, st.First, st.Last, st.Count); err != nil {
				return err
			}
		}
		for username, count := range agg.Users {
			if err := upsertActorUser(tx, a.ID, username, count); err != nil {
				return err
			}
		}
	}
	return nil
}

func clearSourceTx(tx *sql.Tx, source models.Source) error {
	if err := deleteActorsTx(tx, source); err != nil {
		return err
	}
	// Campaign rows are derived from Cowrie events only; a replace must not
	// leave evidence citing sessions that no longer exist.
	if source == models.SourceCowrie {
		if err := clearCampaignDerivedTx(tx); err != nil {
			return err
		}
	}
	// A replacement removes prior event rows, so their input positions
	// no longer certify that a file or journal entry was imported.
	if _, err := tx.Exec("DELETE FROM ingest_state WHERE source=?", source); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM events WHERE source=?", source)
	return err
}

// JournalActorUpdate supplies the actor identity for a journal append. Legacy
// counter fields remain source-compatible but are not trusted: the transaction
// increments durable counters only after deduplication.
type JournalActorUpdate struct {
	Actor     *models.Actor
	IPFirst   time.Time
	IPLast    time.Time
	IPCount   int
	Username  string
	UserCount int
}

// AppendJournalEventAtomic deduplicates an exact normalized journal event and
// writes the event plus its optional actor roll-up in one transaction. Event
// IDs are published to the caller only after the transaction commits.
func (s *Store) AppendJournalEventAtomic(e *models.Event, update *JournalActorUpdate) (inserted bool, err error) {
	defer func() {
		n := 0
		if inserted && err == nil {
			n = 1
		}
		s.observeIngest(models.SourceJournal, n, err)
	}()
	if e == nil {
		return false, errors.New("store: nil journal event")
	}
	if update != nil && update.Actor == nil {
		return false, errors.New("store: journal actor update has nil actor")
	}

	stored := *e
	if update != nil {
		stored.ActorID = update.Actor.ID
	}
	err = s.WithTx(func(tx *sql.Tx) error {
		var err error
		inserted, err = appendJournalEventTx(tx, &stored, update != nil)
		return err
	})
	if err != nil {
		return false, err
	}
	if !inserted {
		return false, nil
	}
	e.ID = stored.ID
	return true, nil
}

// AppendJournalPage commits a bounded journal page and its optional unit
// checkpoint together. Even a page of ignored or duplicate rows may advance.
func (s *Store) AppendJournalPage(ctx context.Context, events []*models.Event, position *IngestState) (count int, resultErr error) {
	defer func() { s.observeIngest(models.SourceJournal, count, resultErr) }()
	if len(events) > 500 {
		return 0, errors.New("journal batch exceeds 500 events")
	}
	// Publish only committed IDs, not a second in-memory page of full events.
	ids := make([]int64, len(events))
	inserted := 0
	err := s.WithTxContext(ctx, func(tx *sql.Tx) error {
		for i, input := range events {
			if input == nil {
				return errors.New("store: nil journal event")
			}
			e := *input
			e.ID = 0
			ok, err := appendJournalEventTx(tx, &e, e.ActorID != "" && e.Kind != models.KindAccepted)
			if err != nil {
				return err
			}
			if ok {
				ids[i] = e.ID
				inserted++
			}
		}
		if position != nil {
			_, err := tx.ExecContext(ctx, upsertIngestState, models.SourceJournal, position.Path, 0, position.Offset, position.HeadSig, time.Now().UTC().Format(time.RFC3339Nano))
			return err
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for i, id := range ids {
		if id != 0 {
			events[i].ID = id
		}
	}
	return inserted, nil
}

// Different journalctl releases spell short-iso's numeric offset as +0530
// or +05:30. Treat only that punctuation as equivalent; the PID, port and
// every byte of the SSH message still distinguish same-second attempts.
// Return the direction of the colon edit without copying the (possibly large)
// message. SQLite evaluates the alternate only for an otherwise matching row.
func journalZoneEdit(raw string) int {
	if len(raw) >= 25 && raw[10] == 'T' && (raw[19] == '+' || raw[19] == '-') {
		if raw[24] == ' ' && raw[22] != ':' {
			return 1 // insert after the offset hour
		}
		if len(raw) > 25 && raw[25] == ' ' && raw[22] == ':' {
			return -1 // remove the offset colon
		}
	}
	return 0
}

func appendJournalEventTx(tx *sql.Tx, stored *models.Event, withActor bool) (bool, error) {
	if stored.Source != models.SourceJournal {
		return false, errors.New("store: journal append source mismatch")
	}
	var exists int
	err := tx.QueryRow(`
SELECT 1
FROM events INDEXED BY idx_events_ts
WHERE ts IN (?, ?)
  AND source = ?
  AND kind = ?
  AND COALESCE(src_ip, '') = ?
  AND COALESCE(src_port, 0) = ?
  AND COALESCE(username, '') = ?
  AND (COALESCE(raw, '') = :raw OR (:zone != 0 AND raw = substr(:raw,1,22) ||
       CASE WHEN :zone=1 THEN ':' || substr(:raw,23) ELSE substr(:raw,24) END))
LIMIT 1`, CanonicalEventTime(stored.TS), stored.TS.UTC().Format(time.RFC3339Nano), stored.Source, stored.Kind, stored.SrcIP, stored.SrcPort, stored.Username, sql.Named("raw", stored.Raw), sql.Named("zone", journalZoneEdit(stored.Raw))).Scan(&exists)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err := insertEvent(tx, stored); err != nil {
		return false, err
	}
	if withActor {
		if err := incrementJournalActorTx(tx, stored); err != nil {
			return false, err
		}
	}
	return true, nil
}

func incrementJournalActorTx(tx *sql.Tx, e *models.Event) error {
	a := &models.Actor{ID: e.ActorID, Source: models.SourceJournal, PrimaryIP: e.SrcIP, FirstSeen: e.TS, LastSeen: e.TS, Intent: "unknown"}
	var first, last, source string
	err := tx.QueryRow("SELECT event_count,unique_users,first_seen,last_seen,source FROM actors WHERE id=?", e.ActorID).Scan(&a.EventCount, &a.UniqueUsers, &first, &last, &source)
	isNew := errors.Is(err, sql.ErrNoRows)
	if err != nil && !isNew {
		return err
	}
	if !isNew {
		if source != "journal" {
			return errors.New("journal actor source mismatch")
		}
		if a.FirstSeen, err = parseTime(first); err != nil {
			return err
		}
		if a.LastSeen, err = parseTime(last); err != nil {
			return err
		}
	}
	a.EventCount++
	if a.FirstSeen.IsZero() || e.TS.Before(a.FirstSeen) {
		a.FirstSeen = e.TS
	}
	if e.TS.After(a.LastSeen) {
		a.LastSeen = e.TS
	}
	a.AttemptsPerHour = float64(a.EventCount) / max(a.LastSeen.Sub(a.FirstSeen).Hours(), 0.25)
	if isNew {
		if err := upsertActor(tx, a); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE journal_summaries SET status='pending' WHERE actor_id=?", a.ID); err != nil {
			return err
		}
	} else {
		// Counter-only updates retain the last stored profile, including legacy
		// unverified evidence. Readers mask it until derivation is current.
		if _, err := tx.Exec("UPDATE actors SET event_count=?,first_seen=?,last_seen=?,attempts_per_hour=? WHERE id=?", a.EventCount, formatFixedUTC(a.FirstSeen), formatFixedUTC(a.LastSeen), a.AttemptsPerHour, a.ID); err != nil {
			return err
		}
	}
	if e.Username != "" && e.Username != "?" {
		res, err := tx.Exec("INSERT INTO actor_users(actor_id,username,count) VALUES(?,?,1) ON CONFLICT(actor_id,username) DO NOTHING", a.ID, e.Username)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec("UPDATE actor_users SET count=count+1 WHERE actor_id=? AND username=?", a.ID, e.Username); err != nil {
				return err
			}
		} else {
			a.UniqueUsers++
		}
	}
	if _, err := tx.Exec("UPDATE actors SET unique_users=? WHERE id=?", a.UniqueUsers, a.ID); err != nil {
		return err
	}
	var ipCount int
	err = tx.QueryRow("SELECT count FROM actor_ips WHERE actor_id=? AND ip=?", a.ID, e.SrcIP).Scan(&ipCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return upsertActorIP(tx, a.ID, e.SrcIP, a.FirstSeen, a.LastSeen, ipCount+1)
}

// UpsertJournalActorAtomic applies the three actor-related writes
// (actor row, single-IP row, optional user row) for a freshly-
// observed journal event in one transaction. The live journal tail
// calls this on every event so callers must keep it cheap; it does
// not iterate event history, only writes the rows the in-memory
// collector says changed.
//
// A nil username (empty or "?") skips the user upsert. The IP row
// is always written because journal actors are one-IP-each.
func (s *Store) UpsertJournalActorAtomic(a *models.Actor, ip string, ipFirst, ipLast time.Time, ipCount int, username string, userCount int) error {
	return s.WithTx(func(tx *sql.Tx) error {
		if err := upsertActor(tx, a); err != nil {
			return err
		}
		if err := upsertActorIP(tx, a.ID, ip, ipFirst, ipLast, ipCount); err != nil {
			return err
		}
		if username != "" && username != "?" {
			if err := upsertActorUser(tx, a.ID, username, userCount); err != nil {
				return err
			}
		}
		return nil
	})
}

func deleteActorsTx(tx *sql.Tx, source models.Source) error {
	if _, err := tx.Exec("DELETE FROM actor_ips WHERE actor_id IN (SELECT id FROM actors WHERE source=?)", source); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM actor_users WHERE actor_id IN (SELECT id FROM actors WHERE source=?)", source); err != nil {
		return err
	}
	// Rebuilding derived state is not permission to remove operator work,
	// including notes left on actors whose last retained event has aged out.
	_, err := tx.Exec("DELETE FROM actors WHERE source=? AND COALESCE(campaigns,'')='' AND COALESCE(notes,'')=''", source)
	return err
}

// ReconcileSessionHASSH transfers only the session's retained evidence between
// lifetime aggregates. Reads, callback and writes share the writer transaction;
// callers must not use Store methods inside reconcile (writeMu is not reentrant).
// The iterator excludes already-canonical rows, so retrying never double-counts.
func (s *Store) ReconcileSessionHASSH(sessionID, newActorID, hassh string,
	reconcile func(map[string]*ActorState, func(func(*models.Event) error) error) ([]*models.AggregatedActor, error)) error {
	if sessionID == "" || hassh == "" || newActorID == "" {
		return errors.New("store: empty HASSH reconciliation identity")
	}
	return s.WithTx(func(tx *sql.Tx) error {
		rows, err := tx.Query("SELECT DISTINCT actor_id FROM events WHERE source=? AND session_id=? AND actor_id<>? AND actor_id<>''", models.SourceCowrie, sessionID, newActorID)
		if err != nil {
			return err
		}
		ids := []string{newActorID}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(ids) > 1 {
			states, err := actorStatesForIDs(tx, ids)
			if err != nil {
				return err
			}
			stream := func(fn func(*models.Event) error) error {
				rows, err := tx.Query(
					"SELECT ts,kind,COALESCE(src_ip,''),COALESCE(username,''),COALESCE(ssh_client,''),COALESCE(command,''),COALESCE(sha256,''),actor_id FROM events WHERE source=? AND session_id=? AND actor_id<>? AND actor_id<>'' ORDER BY ts",
					models.SourceCowrie, sessionID, newActorID)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					e := &models.Event{Source: models.SourceCowrie, SessionID: sessionID, HASSH: hassh}
					var ts string
					if err := rows.Scan(&ts, &e.Kind, &e.SrcIP, &e.Username, &e.SSHClient, &e.Command, &e.SHA256, &e.ActorID); err != nil {
						return err
					}
					e.TS, err = parseTime(ts)
					if err != nil {
						return err
					}
					if err := fn(e); err != nil {
						return err
					}
				}
				return rows.Err()
			}
			updated, err := reconcile(states, stream)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if err := deleteActorChildrenTx(tx, id); err != nil {
					return err
				}
			}
			if err := writeActorsTx(tx, updated); err != nil {
				return err
			}
			for _, agg := range updated {
				a := agg.Actor
				// Retention is not proof that an actor has no lifetime evidence. Only
				// a genuinely empty, unannotated aggregate may be removed.
				if a.ID != newActorID && a.EventCount == 0 && a.Campaigns == "" && !isOperatorNote(a.Notes) {
					if _, err := tx.Exec("DELETE FROM actors WHERE id=?", a.ID); err != nil {
						return err
					}
					// Membership is derived; without this the actor detail
					// shows a ghost member until the next regroup. The
					// campaigns it leaves get their counts refreshed with it.
					if err := removeCampaignMembersTx(tx, []string{a.ID}); err != nil {
						return err
					}
				}
			}
		}
		// Also repairs legacy rows whose actor_id was already moved but whose
		// HASSH was left empty. Blank actor IDs (admin exemptions) stay blank.
		if _, err = tx.Exec("UPDATE events SET hassh=?,actor_id=CASE WHEN COALESCE(actor_id,'')='' THEN actor_id ELSE ? END WHERE source=? AND session_id=? AND (COALESCE(hassh,'')<>? OR (actor_id<>'' AND actor_id<>?))", hassh, newActorID, models.SourceCowrie, sessionID, hassh, newActorID); err != nil {
			return err
		}
		// Scripts and campaign evidence are per session, so they move with
		// the session's events or campaigns would keep citing the IP actor.
		return rekeyCampaignEvidenceTx(tx, sessionID, newActorID)
	})
}

// ActorIDsForSession returns the distinct actor_id values on committed events
// for the given session, excluding excludeID. Used by the late-HASSH
// reconciliation to discover whether a session's earlier events were
// committed under a different (IP-based) actor ID.
func (s *Store) ActorIDsForSession(sessionID, excludeID string) ([]string, error) {
	rows, err := s.db.Query(
		`SELECT DISTINCT actor_id FROM events WHERE session_id=? AND actor_id<>? AND actor_id<>''`,
		sessionID, excludeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
