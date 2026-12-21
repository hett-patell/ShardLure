package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/safefile"
)

type CaptureRetentionPolicy struct {
	CommandsEnabled, FilesEnabled bool
	// EvidenceRoot is explicit deletion authority, never inferred from DB paths.
	// Empty means metadata-only retention, leaving all filesystem bytes intact.
	EvidenceRoot string
}

// Lock order is captureMu -> writeMu -> SQLite transaction. Capture callbacks
// may use ordinary store writes, but must not re-enter discovery/retention.
func (s *Store) SetCaptureRetentionPolicy(policy CaptureRetentionPolicy) {
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	s.capturePolicy = policy
}

// ReleaseUploadBackfillHold stops (released=true) or resumes source retention's
// wait for the upload backfill. The capture runner releases it after the
// backfill has failed on several consecutive runs: a stuck backfill must not
// stop every Cowrie source from ever expiring. It is per process and resumes
// when the backfill next succeeds.
func (s *Store) ReleaseUploadBackfillHold(released bool) {
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	s.uploadBackfillReleased = released
}

// WithCaptureFileAccess ties final file publication/adoption to its durable
// record against retention. Long source copying/hashing stays outside it.
func (s *Store) WithCaptureFileAccess(ctx context.Context, fn func() error) error {
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

// captureEventCeilingTx is called with captureMu held. No active consumers
// means no hold. A missing checkpoint for an enabled consumer means hold all.
func (s *Store) captureEventCeilingTx(tx *sql.Tx) (int64, error) {
	ceiling := int64(math.MaxInt64)
	for _, consumer := range []struct {
		enabled bool
		path    string
	}{{s.capturePolicy.CommandsEnabled, "command-artifacts-v1"}, {s.capturePolicy.FilesEnabled, fileCaptureDiscoveryPath}} {
		if !consumer.enabled {
			continue
		}
		var cursor int64
		err := tx.QueryRow("SELECT offset FROM ingest_state WHERE source='capture' AND path=?", consumer.path).Scan(&cursor)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		ceiling = min(ceiling, cursor)
	}
	return ceiling, nil
}

// RemoveCaptureSourceIfSafe keeps the source decision and one unlink atomic
// against discovery and leases. The callback performs only filesystem work;
// it must never call Store methods. Already queued jobs remain protected even
// when capture is disabled. Undiscovered file history conservatively holds all
// source names until its required provenance has been committed.
func (s *Store) RemoveCaptureSourceIfSafe(ctx context.Context, name string, remove func() (bool, error)) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.ensureFileCaptureTable(); err != nil {
		return false, err
	}
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if s.capturePolicy.FilesEnabled {
		var cursor, latest int64
		err := s.db.QueryRowContext(ctx, "SELECT offset FROM ingest_state WHERE source='capture' AND path=?", fileCaptureDiscoveryPath).Scan(&cursor)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM events").Scan(&latest); err != nil {
			return false, err
		}
		if cursor < latest {
			return false, nil
		}
		// Uploads the downloads-only cursor passed are still being queued by
		// BackfillUploadCaptures. Cowrie never refreshes a deduplicated
		// upload's mtime, so a payload uploaded yesterday can look older than
		// retention; hold every source until the backfill has queued (and so
		// protected) them all.
		var ceiling, progress int64
		err = s.db.QueryRowContext(ctx, "SELECT inode,offset FROM ingest_state WHERE source='capture' AND path=?", fileUploadBackfillPath).Scan(&ceiling, &progress)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if err == nil && progress < ceiling && !s.uploadBackfillReleased {
			return false, nil
		}
	}
	var held bool
	if err := s.db.QueryRowContext(ctx, fileCaptureProtectionQuery, name).Scan(&held); err != nil {
		return false, err
	}
	if held {
		return false, nil
	}
	return remove()
}

const artifactRetentionPage = 256

type expiredArtifact struct {
	id   int64
	path string
}

// Each page is bounded in both row count and field size. Preflight parses all
// timestamps before any deletion; a malformed later page must not authorize
// partially guessing chronological retention. Each deleting page revalidates.
// The "live" (still queued) test is epoch-0 only: later epochs (v27 rotated
// payloads) are inserted terminal by design, so a non-terminal later-epoch row
// is never processed by the capture worker and must not be held forever.
func artifactRetentionPageTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, cursor int64, cutoff time.Time) ([]expiredArtifact, int64, int, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,
CASE WHEN length(CAST(COALESCE(last_seen_at,ts,created_at,'') AS BLOB))<=64 THEN COALESCE(last_seen_at,ts,created_at,'') END,
CASE WHEN length(CAST(COALESCE(local_path,'') AS BLOB))<=4096 THEN COALESCE(local_path,'') END,
COALESCE(origin='quarantine_fetch' AND fetch_epoch=0 AND (status='capturing' OR (status IN ('pending','failed') AND attempt_count<5)),0)
OR (origin='cowrie_file_download' AND substr(url,1,13)='cowrie-event:' AND EXISTS(
 SELECT 1 FROM capture_file_jobs j WHERE j.event_id=CAST(substr(artifacts.url,14) AS INTEGER)
 AND j.state='archived' AND j.result_path=artifacts.local_path
 AND (shardlure_time_key(j.updated_at)>=? OR EXISTS(SELECT 1 FROM events e WHERE e.id=j.event_id))))
FROM artifacts WHERE id>? ORDER BY id LIMIT ?`, formatFixedUTC(cutoff), cursor, artifactRetentionPage)
	if err != nil {
		return nil, cursor, 0, err
	}
	defer rows.Close()
	var expired []expiredArtifact
	n := 0
	for rows.Next() {
		var id int64
		var raw, path sql.NullString
		var live bool
		if err := rows.Scan(&id, &raw, &path, &live); err != nil {
			return nil, cursor, n, err
		}
		cursor = id
		n++
		at, err := parseLedgerTimestamp(raw.String)
		if !raw.Valid || !path.Valid || err != nil {
			return nil, cursor, n, errors.New("capture retention: invalid artifact metadata")
		}
		if !live && at.Before(cutoff) {
			expired = append(expired, expiredArtifact{id, path.String})
		}
	}
	return expired, cursor, n, rows.Err()
}

const evidenceRetentionSchema = `
CREATE TABLE IF NOT EXISTS evidence_retention (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 path TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_artifacts_retention_path ON artifacts(local_path) WHERE local_path<>'';
CREATE INDEX IF NOT EXISTS idx_capture_retention_result ON capture_file_jobs(result_path) WHERE state='archived' AND result_path<>'';
`

func (s *Store) lockCaptureRetention(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.captureMu.TryLock() {
		return nil
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if s.captureMu.TryLock() {
				return nil
			}
		}
	}
}

func (s *Store) purgeArtifacts(ctx context.Context, cutoff time.Time) error {
	var cursor int64
	for {
		_, end, n, err := artifactRetentionPageTx(ctx, s.db, cursor, cutoff)
		if err != nil {
			return err
		}
		cursor = end
		if n < artifactRetentionPage {
			break
		}
	}
	cursor = 0
	var unsafe bool
	for {
		n := 0
		err := func() error {
			if err := s.lockCaptureRetention(ctx); err != nil {
				return err
			}
			defer s.captureMu.Unlock()
			return s.WithTxContext(ctx, func(tx *sql.Tx) error {
				// Take the SQLite writer before selecting an expiring page.
				if _, err := tx.ExecContext(ctx, "DELETE FROM artifacts WHERE id=-1"); err != nil {
					return err
				}
				rows, end, count, err := artifactRetentionPageTx(ctx, tx, cursor, cutoff)
				if err != nil {
					return err
				}
				ids := make([]int64, 0, len(rows))
				for _, row := range rows {
					ids = append(ids, row.id)
					if row.path == "" || s.capturePolicy.EvidenceRoot == "" {
						continue
					}
					if !s.safeEvidenceRetentionPath(row.path) || !s.safeEvidenceRetentionPath(row.path+".txt") {
						unsafe = true
						continue
					}
					// Either both metadata removal and its retry intent commit,
					// or retention has not committed anything for this page.
					if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO evidence_retention(path) VALUES(?)", row.path); err != nil {
						return err
					}
				}
				cursor, n = end, count
				return deleteRowsByID(tx, "artifacts", ids)
			})
		}()
		if err != nil {
			return err
		}
		if n < artifactRetentionPage {
			if unsafe {
				return safefile.ErrUnsafePath
			}
			return nil
		}
	}
}

func (s *Store) drainEvidenceRetention(ctx context.Context) error {
	// Bound the page, and advance even past refused paths so one persistent
	// filesystem error does not hold up other expired paths.
	var cursor int64
	var firstErr error
	for {
		var id int64
		err := s.db.QueryRowContext(ctx, "SELECT id FROM evidence_retention WHERE id>? ORDER BY id LIMIT 1", cursor).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return firstErr
		}
		if err != nil {
			return errors.Join(firstErr, err)
		}
		cursor = id
		if err := s.retireEvidenceIntent(ctx, id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
}

func (s *Store) retireEvidenceIntent(ctx context.Context, id int64) error {
	if err := s.lockCaptureRetention(ctx); err != nil {
		return err
	}
	defer s.captureMu.Unlock()
	if s.capturePolicy.EvidenceRoot == "" {
		return nil // Pending work does not create new deletion authority.
	}
	return s.WithTxContext(ctx, func(tx *sql.Tx) error {
		// Serialize decisions across Store handles as well as goroutines. Hold
		// the writer until removal is synced and its durable intent acknowledged.
		if _, err := tx.ExecContext(ctx, "DELETE FROM evidence_retention WHERE id=-1"); err != nil {
			return err
		}
		var path string
		err := tx.QueryRowContext(ctx, "SELECT path FROM evidence_retention WHERE id=?", id).Scan(&path)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var retained, job bool
		const referenced = `SELECT EXISTS(SELECT 1 FROM artifacts WHERE local_path<>'' AND local_path=?),
EXISTS(SELECT 1 FROM capture_file_jobs WHERE state='archived' AND result_path<>'' AND result_path=?)`
		if err := tx.QueryRowContext(ctx, referenced, path, path).Scan(&retained, &job); err != nil {
			return err
		}
		if !retained && job {
			return nil // May be between the artifact and diagnostic purge.
		}
		if !retained {
			if err := s.removeEvidenceFile(path); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, referenced, path+".txt", path+".txt").Scan(&retained, &job); err != nil {
				return err
			}
			if !retained && job {
				return nil
			}
			if !retained {
				if err := s.removeEvidenceFile(path + ".txt"); err != nil {
					return err
				}
			}
		} // Retained base evidence owns its transcript; its row owns later cleanup.
		_, err = tx.ExecContext(ctx, "DELETE FROM evidence_retention WHERE id=?", id)
		return err
	})
}

func (s *Store) safeEvidenceRetentionPath(path string) bool {
	root, err := filepath.Abs(s.capturePolicy.EvidenceRoot)
	if err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	for _, protected := range []string{s.path, s.path + "-wal", s.path + "-shm", s.path + "-journal"} {
		if path == protected {
			return false
		}
	}
	return true
}

// Called with captureMu and the SQLite writer held. Evidence output is owned
// by this service, unlike incoming Cowrie sources. A direct identity-checked
// unlink there leaves no staging rename whose path would be lost on a crash.
func (s *Store) removeEvidenceFile(path string) error {
	if !s.safeEvidenceRetentionPath(path) {
		return safefile.ErrUnsafePath
	}
	parent, err := safefile.OpenRoot(filepath.Dir(path))
	if errors.Is(err, safefile.ErrNotExist) {
		// A missing mount/output root is not proof that its evidence is gone.
		root, err := safefile.OpenRoot(s.capturePolicy.EvidenceRoot)
		if err != nil {
			return err
		}
		defer root.Close()
		return root.CheckOutput()
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.CheckOutput(); err != nil {
		return err
	}
	name := filepath.Base(path)
	f, err := parent.OpenRegular(name)
	if errors.Is(err, safefile.ErrNotExist) {
		// A previous attempt may have removed the file but failed to sync.
		return parent.Sync()
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return safefile.ErrIO
	}
	if err := parent.RemoveCreated(name, info); err != nil {
		return err
	}
	return parent.Sync()
}

func (s *Store) purgeCaptureDiagnostics(ctx context.Context, cutoff time.Time) error {
	for _, target := range []struct{ table, key, clock, predicate string }{
		{"capture_file_jobs", "id", "updated_at", "state IN ('archived','rejected','failed') AND NOT EXISTS(SELECT 1 FROM events WHERE events.id=capture_file_jobs.event_id)"},
		{"capture_discovery_errors", "event_id", "created_at", "NOT EXISTS(SELECT 1 FROM events WHERE events.id=capture_discovery_errors.event_id)"},
	} {
		var cursor int64
		for {
			n := 0
			err := s.WithTxContext(ctx, func(tx *sql.Tx) error {
				rows, err := tx.QueryContext(ctx, "SELECT "+target.key+","+target.clock+" FROM "+target.table+" WHERE "+target.key+">? AND "+target.predicate+" ORDER BY "+target.key+" LIMIT ?", cursor, artifactRetentionPage)
				if err != nil {
					return err
				}
				var ids []int64
				for rows.Next() {
					var id int64
					var raw string
					if err := rows.Scan(&id, &raw); err != nil {
						rows.Close()
						return err
					}
					cursor = id
					n++
					at, err := parseLedgerTimestamp(raw)
					if err != nil {
						rows.Close()
						return errors.New("capture retention: invalid diagnostic time")
					}
					if at.Before(cutoff) {
						ids = append(ids, id)
					}
				}
				readErr := rows.Err()
				rows.Close()
				if readErr != nil {
					return readErr
				}
				for _, id := range ids {
					if _, err := tx.ExecContext(ctx, "DELETE FROM "+target.table+" WHERE "+target.key+"=? AND "+target.predicate, id); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
			if n < artifactRetentionPage {
				break
			}
		}
	}
	return nil
}
