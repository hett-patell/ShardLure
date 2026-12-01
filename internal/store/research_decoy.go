package store

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strings"
	"time"
)

// Decoy file evidence is deliberately separate from events and actors. The
// existing command/share classifiers must never treat an emulated filesystem
// read as a command, a download, or an actor signal.
const (
	DecoyEvidenceEmulatedRead     = "emulated_read"
	DecoyEvidenceDenied           = "declared_asset_denied"
	DecoyEvidenceObservedTransfer = "observed_transfer"
)

// DecoyAsset is a synthetic file planted by install/persona/bait. The IDs are
// stable across runs and are the only asset identifiers accepted from the
// sensor. The paths are metadata for the operator; file contents never leave
// Cowrie.
type DecoyAsset struct {
	ID   string
	Path string
}

// decoyAssets is ordered so renders and JSON rows are deterministic. Keep it
// in sync with install/persona/bait and the optional Cowrie patch.
var decoyAssets = []DecoyAsset{
	{"etc_nginx_sites_available_api_conf", "/etc/nginx/sites-available/api.conf"},
	{"home_deploy_ssh_id_rsa", "/home/deploy/.ssh/id_rsa"},
	{"home_ubuntu_aws_config", "/home/ubuntu/.aws/config"},
	{"home_ubuntu_aws_credentials", "/home/ubuntu/.aws/credentials"},
	{"opt_app_env", "/opt/app/.env"},
	{"opt_app_config_database_yml", "/opt/app/config/database.yml"},
	{"opt_app_docker_compose_yml", "/opt/app/docker-compose.yml"},
	{"opt_app_secrets_stripe_env", "/opt/app/secrets/stripe.env"},
	{"root_bash_history", "/root/.bash_history"},
	{"var_backups_nightly_readme_txt", "/var/backups/nightly/README.txt"},
	{"var_backups_nightly_db_credentials_txt", "/var/backups/nightly/db_credentials.txt"},
}

var decoyAssetPath = func() map[string]string {
	m := make(map[string]string, len(decoyAssets))
	for _, asset := range decoyAssets {
		m[asset.ID] = asset.Path
	}
	return m
}()

// DecoyAssets returns a copy of the bounded synthetic-asset catalog.
func DecoyAssets() []DecoyAsset {
	return append([]DecoyAsset(nil), decoyAssets...)
}

// DecoyAssetPath reports the synthetic path for a declared asset ID.
func DecoyAssetPath(id string) (string, bool) {
	path, ok := decoyAssetPath[strings.TrimSpace(id)]
	return path, ok
}

// DecoyObservation is one exact typed sensor event. There is intentionally no
// field for a command, path body, file content, credential, or byte payload.
type DecoyObservation struct {
	TS        time.Time
	SessionID string
	SrcIP     string
	AssetID   string
	Evidence  string
}

// ValidateDecoyObservation rejects malformed sensor rows before they reach
// storage. Ingest applies the same rules at the log boundary, so an
// attacker-influenced field cannot invent an asset or evidence class.
//
// "Sensor origin" here means the trusted local Cowrie JSON log, not a
// cryptographic claim: this is structural validation. A caller able to write
// that log could forge a well-formed row, so the dashboard must never present
// these rows as authenticated beyond local sensor provenance.
func ValidateDecoyObservation(o DecoyObservation) error {
	if o.TS.IsZero() {
		return fmt.Errorf("decoy observation: missing timestamp")
	}
	if strings.TrimSpace(o.SessionID) == "" || len(o.SessionID) > 512 {
		return fmt.Errorf("decoy observation: invalid session")
	}
	ip := strings.TrimSpace(o.SrcIP)
	if ip == "" || len(ip) > 128 || net.ParseIP(ip) == nil {
		return fmt.Errorf("decoy observation: invalid source address")
	}
	if _, ok := DecoyAssetPath(o.AssetID); !ok {
		return fmt.Errorf("decoy observation: undeclared asset")
	}
	switch o.Evidence {
	case DecoyEvidenceEmulatedRead, DecoyEvidenceDenied, DecoyEvidenceObservedTransfer:
	default:
		return fmt.Errorf("decoy observation: invalid evidence class")
	}
	return nil
}

// DecoyEvidence is metadata plus a bounded newest-first observation slice for
// one operator-selected window.
type DecoyEvidence struct {
	Since, Until time.Time
	Total        int
	Sessions     int
	Observations []DecoyObservation
	Assets       []DecoyAssetEvidence
}

// DecoyAssetEvidence is per-asset coverage within the same window. Counts are
// exact sensor events; a zero does not prove no access when instrumentation is
// absent.
type DecoyAssetEvidence struct {
	Asset     DecoyAsset
	Reads     int
	Denied    int
	Transfers int
	LastSeen  time.Time
}

// The primary key is the dedup contract: at most one observation for the same
// operation (evidence), synthetic asset, session, and exact sensor instant.
// Re-reading a cowrie line after a failed checkpoint cannot inflate counts.
const decoySchema = `
CREATE TABLE IF NOT EXISTS decoy_file_observations (
  ts            TEXT NOT NULL,
  ts_unix_ns    INTEGER NOT NULL,
  session_id    TEXT NOT NULL,
  src_ip        TEXT NOT NULL,
  asset_id      TEXT NOT NULL,
  evidence      TEXT NOT NULL,
  PRIMARY KEY (ts_unix_ns, session_id, asset_id, evidence)
);`

func (s *Store) ensureDecoyTable() error {
	s.onceDecoy.Do(func() {
		_, s.errDecoy = s.execWrite(decoySchema)
	})
	return s.errDecoy
}

// decoyTableExists is a read-only probe. The dashboard must not create the
// optional evidence table: only the ingest recorder writes one, so a deployment
// without the instrumentation never pays DDL or gains an empty table from a
// read or a maintenance pass.
func (s *Store) decoyTableExists() (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='decoy_file_observations'`).Scan(&n)
	return n > 0, err
}

func emptyDecoyAssetEvidence() []DecoyAssetEvidence {
	out := make([]DecoyAssetEvidence, 0, len(decoyAssets))
	for _, asset := range decoyAssets {
		out = append(out, DecoyAssetEvidence{Asset: asset})
	}
	return out
}

// RecordDecoyObservations inserts exact typed observations and returns how
// many were new. The primary key makes a re-read cowrie line a no-op. Any
// invalid row rejects the whole batch instead of silently weakening evidence.
func (s *Store) RecordDecoyObservations(ctx context.Context, observations []DecoyObservation) (int, error) {
	if len(observations) == 0 {
		return 0, nil
	}
	for _, o := range observations {
		if err := ValidateDecoyObservation(o); err != nil {
			return 0, err
		}
	}
	if err := s.ensureDecoyTable(); err != nil {
		return 0, fmt.Errorf("ensure decoy evidence table: %w", err)
	}
	inserted := 0
	err := s.WithTxContext(ctx, func(tx *sql.Tx) error {
		for _, o := range observations {
			res, err := tx.Exec(`INSERT OR IGNORE INTO decoy_file_observations
(ts, ts_unix_ns, session_id, src_ip, asset_id, evidence) VALUES (?,?,?,?,?,?)`,
				formatFixedUTC(o.TS), o.TS.UTC().UnixNano(),
				strings.TrimSpace(o.SessionID), strings.TrimSpace(o.SrcIP),
				strings.TrimSpace(o.AssetID), o.Evidence)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			inserted += int(n)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("record decoy observations: %w", err)
	}
	return inserted, nil
}

// DecoyEvidenceBetween returns window metadata, per-asset coverage (including
// declared assets with no events), and at most limit newest observations. It
// reads only the dedicated decoy table, never command text or file bodies.
func (s *Store) DecoyEvidenceBetween(ctx context.Context, since, until time.Time, limit int) (DecoyEvidence, error) {
	out := DecoyEvidence{Since: since.UTC(), Until: until.UTC()}
	if !until.After(since) {
		return out, fmt.Errorf("decoy evidence: empty window")
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	exists, err := s.decoyTableExists()
	if err != nil {
		return out, fmt.Errorf("probe decoy evidence table: %w", err)
	}
	if !exists {
		out.Assets = emptyDecoyAssetEvidence()
		return out, nil
	}
	lo, hi := since.UTC().UnixNano(), until.UTC().UnixNano()

	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COUNT(DISTINCT session_id) FROM decoy_file_observations
WHERE ts_unix_ns>=? AND ts_unix_ns<?`, lo, hi).Scan(&out.Total, &out.Sessions); err != nil {
		return out, fmt.Errorf("count decoy evidence: %w", err)
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT ts, session_id, src_ip, asset_id, evidence FROM decoy_file_observations
WHERE ts_unix_ns>=? AND ts_unix_ns<? ORDER BY ts_unix_ns DESC, session_id, asset_id LIMIT ?`,
		lo, hi, limit)
	if err != nil {
		return out, fmt.Errorf("read decoy evidence: %w", err)
	}
	defer rows.Close()
	out.Observations = make([]DecoyObservation, 0, limit)
	for rows.Next() {
		var ts, session, srcIP, asset, evidence string
		if err := rows.Scan(&ts, &session, &srcIP, &asset, &evidence); err != nil {
			return out, fmt.Errorf("scan decoy evidence: %w", err)
		}
		observed, err := parseTime(ts)
		if err != nil {
			return out, fmt.Errorf("decoy evidence timestamp: %w", err)
		}
		out.Observations = append(out.Observations, DecoyObservation{
			TS: observed, SessionID: session, SrcIP: srcIP, AssetID: asset, Evidence: evidence,
		})
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("iterate decoy evidence: %w", err)
	}

	byAsset := make(map[string]*DecoyAssetEvidence, len(decoyAssets))
	for _, asset := range decoyAssets {
		byAsset[asset.ID] = &DecoyAssetEvidence{Asset: asset}
	}
	coverage, err := s.db.QueryContext(ctx,
		`SELECT asset_id, evidence, COUNT(*), MAX(ts_unix_ns) FROM decoy_file_observations
WHERE ts_unix_ns>=? AND ts_unix_ns<? GROUP BY asset_id, evidence`, lo, hi)
	if err != nil {
		return out, fmt.Errorf("read decoy asset coverage: %w", err)
	}
	defer coverage.Close()
	for coverage.Next() {
		var assetID, evidence string
		var count int
		var lastNS int64
		if err := coverage.Scan(&assetID, &evidence, &count, &lastNS); err != nil {
			return out, fmt.Errorf("scan decoy asset coverage: %w", err)
		}
		entry := byAsset[assetID]
		if entry == nil {
			continue // rows written before an asset was removed from the catalog
		}
		switch evidence {
		case DecoyEvidenceEmulatedRead:
			entry.Reads += count
		case DecoyEvidenceDenied:
			entry.Denied += count
		case DecoyEvidenceObservedTransfer:
			entry.Transfers += count
		}
		if last := time.Unix(0, lastNS).UTC(); last.After(entry.LastSeen) {
			entry.LastSeen = last
		}
	}
	if err := coverage.Err(); err != nil {
		return out, fmt.Errorf("iterate decoy asset coverage: %w", err)
	}
	out.Assets = make([]DecoyAssetEvidence, 0, len(decoyAssets))
	for _, asset := range decoyAssets {
		out.Assets = append(out.Assets, *byAsset[asset.ID])
	}
	return out, nil
}
