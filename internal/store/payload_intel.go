package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// PayloadIntel is a cached third-party verdict about a captured payload,
// keyed by its sha256.
//
// Why a separate table from ip_enrichment: that table is keyed by IP and its
// rows expire on a 24h TTL because an address's reputation genuinely changes.
// A FILE hash is immutable, and so is the verdict about it in any practical
// sense, so payload verdicts get their own table with a much longer TTL. That
// matters here because VirusTotal's free tier allows only 4 requests/minute —
// re-asking on a 24h cycle for every payload on the dashboard would exhaust
// the quota and return nothing useful.
type PayloadIntel struct {
	SHA256    string
	Source    string
	Payload   string
	FetchedAt time.Time
}

// Bounds on the evidence kept beside the cache row. A file hash's provider
// answer changes rarely, so a small changed-observation history is enough;
// capping it per (hash, provider) keeps a frequently re-looked-up hash from
// growing without limit. Manual claims are capped per (hash, kind) for the
// same reason.
const (
	payloadIntelHistoryCap = 20
	payloadIntelClaimCap   = 32
)

// Manual, operator-entered claim kinds. They are deliberately distinct from
// the provider's own current verdict and threat label: an exact-hash report
// reference is not a family attribution, and a confirmed alias is not a
// suggestion from an engine.
const (
	PayloadClaimReportReference = "report_reference"
	PayloadClaimFamilyAlias     = "family_alias"

	payloadClaimDefaultSource = "operator"
)

// ErrPayloadIntelClaimInvalid marks a rejected manual claim. The web layer
// maps it to 400 without echoing the submitted text.
var ErrPayloadIntelClaimInvalid = errors.New("payload intel claim: invalid")

// PayloadIntelObservation is one distinct provider claim recorded when an
// operator-requested lookup succeeded. It keeps the provider's reported
// analysis time and our retrieval time separate, and keeps "not found" (the
// provider has never seen the hash) distinct from an analyzed file whose
// engine counts are mostly undetected.
type PayloadIntelObservation struct {
	Found        bool
	Verdict      string
	Malicious    int
	Suspicious   int
	Harmless     int
	Undetected   int
	TotalEngines int
	ThreatLabel  string
	AnalysisAt   *time.Time
	RetrievedAt  time.Time
}

// PayloadIntelClaim is operator-confirmed metadata about an exact hash. It is
// stored separately from the provider verdict so the two never read as one
// source of truth.
type PayloadIntelClaim struct {
	SHA256    string
	Type      string
	Value     string
	Source    string
	CreatedAt time.Time
}

// ensurePayloadIntelTable creates the cache and its evidence tables on first
// use, following the same lazy sync.Once pattern as the other side tables so
// DDL never runs under writeMu on a hot path. Lazy DDL also means a released
// database upgrades itself on the first payload-intel operation rather than
// through the numbered migration ladder.
func (s *Store) ensurePayloadIntelTable() error {
	s.oncePayloadIntel.Do(func() {
		_, s.errPayloadIntel = s.execWrite(`
CREATE TABLE IF NOT EXISTS payload_intel (
  sha256     TEXT NOT NULL,
  source     TEXT NOT NULL,
  payload    TEXT NOT NULL,
  fetched_at TEXT NOT NULL,
  PRIMARY KEY (sha256, source)
);
CREATE INDEX IF NOT EXISTS idx_payload_intel_fetched ON payload_intel(fetched_at);
CREATE TABLE IF NOT EXISTS payload_intel_history (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  sha256        TEXT NOT NULL,
  source        TEXT NOT NULL,
  claim_key     TEXT NOT NULL,
  found         INTEGER NOT NULL,
  verdict       TEXT NOT NULL,
  malicious     INTEGER NOT NULL,
  suspicious    INTEGER NOT NULL,
  harmless      INTEGER NOT NULL,
  undetected    INTEGER NOT NULL,
  total_engines INTEGER NOT NULL,
  threat_label  TEXT NOT NULL,
  analysis_at   TEXT,
  retrieved_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payload_intel_history_lookup
  ON payload_intel_history(sha256, source, id);
CREATE TABLE IF NOT EXISTS payload_intel_claims (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  sha256      TEXT NOT NULL,
  claim_type  TEXT NOT NULL,
  value       TEXT NOT NULL,
  source      TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  UNIQUE(sha256, claim_type, source, value)
);
CREATE INDEX IF NOT EXISTS idx_payload_intel_claims_lookup
  ON payload_intel_claims(sha256, claim_type, id);
`)
	})
	return s.errPayloadIntel
}

// GetPayloadIntel returns the cached verdict for (sha256, source).
func (s *Store) GetPayloadIntel(sha, source string) (PayloadIntel, bool, error) {
	if sha == "" || source == "" {
		return PayloadIntel{}, false, nil
	}
	if err := s.ensurePayloadIntelTable(); err != nil {
		return PayloadIntel{}, false, err
	}
	var rec PayloadIntel
	var ts string
	err := s.db.QueryRow(`
SELECT sha256, source, payload, fetched_at
FROM payload_intel WHERE sha256=? AND source=?`, sha, source).
		Scan(&rec.SHA256, &rec.Source, &rec.Payload, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return PayloadIntel{}, false, nil
	}
	if err != nil {
		return PayloadIntel{}, false, err
	}
	if t, perr := time.Parse(time.RFC3339Nano, ts); perr == nil {
		rec.FetchedAt = t
	}
	return rec, true, nil
}

// PutPayloadIntel upserts a verdict. Callers must only store SUCCESSFUL
// lookups: caching an error would mean a transient rate-limit response
// suppressed a real verdict for the whole TTL.
//
// The cache write and the changed-observation history share one transaction:
// a reader never sees a new cached verdict with the previous observation as
// its latest history entry. History records only distinct semantic claims, so
// a re-fetch that changes just the retrieval time (or other JSON identity
// noise) does not append a row.
func (s *Store) PutPayloadIntel(sha, source, payload string) error {
	if sha == "" || source == "" {
		return nil
	}
	if err := s.ensurePayloadIntelTable(); err != nil {
		return err
	}
	now := time.Now().UTC()
	obs, hasObservation := parsePayloadIntelObservation(payload, now)
	return s.WithTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`
INSERT INTO payload_intel (sha256, source, payload, fetched_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(sha256, source) DO UPDATE SET
  payload=excluded.payload,
  fetched_at=excluded.fetched_at`,
			sha, source, payload, now.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if !hasObservation {
			return nil
		}
		return appendPayloadIntelObservationTx(tx, sha, source, obs)
	})
}

// payloadIntelCacheShape is the subset of the provider verdict JSON needed to
// build a semantic claim. It deliberately mirrors the camelCase cache format
// without importing the provider package into store.
type payloadIntelCacheShape struct {
	Found        bool       `json:"found"`
	Verdict      string     `json:"verdict"`
	Malicious    int        `json:"malicious"`
	Suspicious   int        `json:"suspicious"`
	Harmless     int        `json:"harmless"`
	Undetected   int        `json:"undetected"`
	TotalEngine  int        `json:"totalEngines"`
	ThreatLabel  string     `json:"threatLabel"`
	LastAnalysis *time.Time `json:"lastAnalysis"`
	FetchedAt    time.Time  `json:"fetchedAt"`
}

// parsePayloadIntelObservation returns the claim worth recording, or false
// when the payload is not a provider report (malformed JSON, or a row with no
// verdict identity at all). Error responses never reach this table because
// the resolver only calls PutPayloadIntel on success; the guard keeps a
// caller that violates that contract from writing an error-shaped row.
func parsePayloadIntelObservation(payload string, now time.Time) (PayloadIntelObservation, bool) {
	var shape payloadIntelCacheShape
	if err := json.Unmarshal([]byte(payload), &shape); err != nil {
		return PayloadIntelObservation{}, false
	}
	if shape.Verdict == "" && !shape.Found && shape.LastAnalysis == nil {
		return PayloadIntelObservation{}, false
	}
	total := shape.TotalEngine
	if total == 0 {
		total = shape.Malicious + shape.Suspicious + shape.Harmless + shape.Undetected
	}
	obs := PayloadIntelObservation{
		Found:        shape.Found,
		Verdict:      shape.Verdict,
		Malicious:    shape.Malicious,
		Suspicious:   shape.Suspicious,
		Harmless:     shape.Harmless,
		Undetected:   shape.Undetected,
		TotalEngines: total,
		ThreatLabel:  shape.ThreatLabel,
		RetrievedAt:  now,
	}
	if !shape.FetchedAt.IsZero() {
		obs.RetrievedAt = shape.FetchedAt.UTC()
	}
	if shape.LastAnalysis != nil {
		t := shape.LastAnalysis.UTC()
		obs.AnalysisAt = &t
	}
	return obs, true
}

// payloadIntelObservationClaimKey is the semantic identity of a claim. It
// excludes retrieval time and presentation fields (permalink, names, cache
// version) so those fluctuations do not masquerade as changed observations.
func payloadIntelObservationClaimKey(obs PayloadIntelObservation) string {
	key, err := json.Marshal(struct {
		Found        bool       `json:"found"`
		Verdict      string     `json:"verdict"`
		Malicious    int        `json:"malicious"`
		Suspicious   int        `json:"suspicious"`
		Harmless     int        `json:"harmless"`
		Undetected   int        `json:"undetected"`
		TotalEngines int        `json:"totalEngines"`
		ThreatLabel  string     `json:"threatLabel"`
		AnalysisAt   *time.Time `json:"analysisAt"`
	}{
		Found: obs.Found, Verdict: obs.Verdict,
		Malicious: obs.Malicious, Suspicious: obs.Suspicious,
		Harmless: obs.Harmless, Undetected: obs.Undetected,
		TotalEngines: obs.TotalEngines, ThreatLabel: obs.ThreatLabel,
		AnalysisAt: obs.AnalysisAt,
	})
	if err != nil {
		// Marshalling a struct of scalars/time cannot fail; a defensive
		// fallback still keeps the row bounded and comparable.
		return fmt.Sprintf("%t|%s|%d|%d|%d|%d|%d|%s|%v",
			obs.Found, obs.Verdict, obs.Malicious, obs.Suspicious,
			obs.Harmless, obs.Undetected, obs.TotalEngines, obs.ThreatLabel, obs.AnalysisAt)
	}
	return string(key)
}

func appendPayloadIntelObservationTx(tx *sql.Tx, sha, source string, obs PayloadIntelObservation) error {
	key := payloadIntelObservationClaimKey(obs)
	var last string
	err := tx.QueryRow(`
SELECT claim_key FROM payload_intel_history
WHERE sha256=? AND source=? ORDER BY id DESC LIMIT 1`, sha, source).Scan(&last)
	switch {
	case err == nil && last == key:
		return nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}

	var analysis any
	if obs.AnalysisAt != nil {
		analysis = obs.AnalysisAt.UTC().Format(time.RFC3339Nano)
	}
	if _, err := tx.Exec(`
INSERT INTO payload_intel_history
  (sha256, source, claim_key, found, verdict, malicious, suspicious,
   harmless, undetected, total_engines, threat_label, analysis_at, retrieved_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sha, source, key, obs.Found, obs.Verdict, obs.Malicious, obs.Suspicious,
		obs.Harmless, obs.Undetected, obs.TotalEngines, obs.ThreatLabel,
		analysis, obs.RetrievedAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	// Keep only the newest cap rows for this (hash, provider).
	_, err = tx.Exec(`
DELETE FROM payload_intel_history
WHERE sha256=? AND source=? AND id NOT IN (
  SELECT id FROM payload_intel_history
  WHERE sha256=? AND source=? ORDER BY id DESC LIMIT ?
)`, sha, source, sha, source, payloadIntelHistoryCap)
	return err
}

// PayloadIntelBySource returns every cached verdict for one source, keyed by
// sha256. Used by the payload panel to decorate a page of payloads in ONE
// query instead of a point lookup per row (the N+1 the bazaar join already
// had to fix once).
func (s *Store) PayloadIntelBySource(source string, shas []string) (map[string]PayloadIntel, error) {
	out := map[string]PayloadIntel{}
	if source == "" || len(shas) == 0 {
		return out, nil
	}
	if err := s.ensurePayloadIntelTable(); err != nil {
		return nil, err
	}
	// Build a bounded IN list. The caller pages the payload panel, so this is
	// tens of hashes, not thousands.
	const maxIn = 500
	if len(shas) > maxIn {
		shas = shas[:maxIn]
	}
	q := `SELECT sha256, source, payload, fetched_at FROM payload_intel WHERE source=? AND sha256 IN (`
	args := []any{source}
	for i, sha := range shas {
		if i > 0 {
			q += ","
		}
		q += "?"
		args = append(args, sha)
	}
	q += ")"

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rec PayloadIntel
		var ts string
		if err := rows.Scan(&rec.SHA256, &rec.Source, &rec.Payload, &ts); err != nil {
			return nil, err
		}
		if t, perr := time.Parse(time.RFC3339Nano, ts); perr == nil {
			rec.FetchedAt = t
		}
		out[rec.SHA256] = rec
	}
	return out, rows.Err()
}

// PayloadIntelHistory returns recorded provider observations for
// (sha256, source), newest first. limit is clamped to the same bound the
// writer enforces, so the read path cannot be made to materialize an
// unbounded number of rows.
func (s *Store) PayloadIntelHistory(sha, source string, limit int) ([]PayloadIntelObservation, error) {
	if sha == "" || source == "" {
		return nil, nil
	}
	if err := s.ensurePayloadIntelTable(); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > payloadIntelHistoryCap {
		limit = payloadIntelHistoryCap
	}
	rows, err := s.db.Query(`
SELECT found, verdict, malicious, suspicious, harmless, undetected,
       total_engines, threat_label, analysis_at, retrieved_at
FROM payload_intel_history
WHERE sha256=? AND source=?
ORDER BY id DESC LIMIT ?`, sha, source, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]PayloadIntelObservation, 0, limit)
	for rows.Next() {
		var (
			obs           PayloadIntelObservation
			found         int
			analysis      sql.NullString
			retrievedText string
		)
		if err := rows.Scan(&found, &obs.Verdict, &obs.Malicious, &obs.Suspicious,
			&obs.Harmless, &obs.Undetected, &obs.TotalEngines, &obs.ThreatLabel,
			&analysis, &retrievedText); err != nil {
			return nil, err
		}
		obs.Found = found != 0
		retrieved, err := time.Parse(time.RFC3339Nano, retrievedText)
		if err != nil {
			return nil, err
		}
		obs.RetrievedAt = retrieved.UTC()
		if analysis.Valid && analysis.String != "" {
			at, err := time.Parse(time.RFC3339Nano, analysis.String)
			if err != nil {
				return nil, err
			}
			at = at.UTC()
			obs.AnalysisAt = &at
		}
		out = append(out, obs)
	}
	return out, rows.Err()
}

// PutPayloadIntelClaim records one operator-confirmed claim about an exact
// SHA-256. Duplicate (hash, kind, source, value) submissions are idempotent,
// and each kind is capped per hash. This never fetches value: a report
// reference is inert text even when it is a URL.
func (s *Store) PutPayloadIntelClaim(sha, claimType, value, source string) (PayloadIntelClaim, error) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !isPayloadIntelSHA256(sha) {
		return PayloadIntelClaim{}, fmt.Errorf("%w: sha must be a 64-character hex sha256", ErrPayloadIntelClaimInvalid)
	}
	claimType = strings.TrimSpace(claimType)
	switch claimType {
	case PayloadClaimReportReference:
		value = strings.TrimSpace(value)
		if !validPayloadIntelReportReference(value) {
			return PayloadIntelClaim{}, fmt.Errorf("%w: report reference must be an absolute http(s) URL", ErrPayloadIntelClaimInvalid)
		}
	case PayloadClaimFamilyAlias:
		value = strings.TrimSpace(value)
		if !validPayloadIntelClaimText(value, 128) {
			return PayloadIntelClaim{}, fmt.Errorf("%w: family alias must be 1..128 printable characters", ErrPayloadIntelClaimInvalid)
		}
	default:
		return PayloadIntelClaim{}, fmt.Errorf("%w: type must be %q or %q", ErrPayloadIntelClaimInvalid,
			PayloadClaimReportReference, PayloadClaimFamilyAlias)
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = payloadClaimDefaultSource
	}
	if !validPayloadIntelClaimText(source, 64) {
		return PayloadIntelClaim{}, fmt.Errorf("%w: source must be 1..64 printable characters", ErrPayloadIntelClaimInvalid)
	}
	if err := s.ensurePayloadIntelTable(); err != nil {
		return PayloadIntelClaim{}, err
	}

	now := time.Now().UTC()
	var out PayloadIntelClaim
	err := s.WithTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`
INSERT INTO payload_intel_claims (sha256, claim_type, value, source, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(sha256, claim_type, source, value) DO NOTHING`,
			sha, claimType, value, source, now.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if _, err := tx.Exec(`
DELETE FROM payload_intel_claims
WHERE sha256=? AND claim_type=? AND id NOT IN (
  SELECT id FROM payload_intel_claims
  WHERE sha256=? AND claim_type=? ORDER BY id DESC LIMIT ?
)`, sha, claimType, sha, claimType, payloadIntelClaimCap); err != nil {
			return err
		}
		var createdText string
		if err := tx.QueryRow(`
SELECT sha256, claim_type, value, source, created_at
FROM payload_intel_claims
WHERE sha256=? AND claim_type=? AND source=? AND value=?`,
			sha, claimType, source, value).
			Scan(&out.SHA256, &out.Type, &out.Value, &out.Source, &createdText); err != nil {
			return err
		}
		created, err := time.Parse(time.RFC3339Nano, createdText)
		if err != nil {
			return err
		}
		out.CreatedAt = created.UTC()
		return nil
	})
	if err != nil {
		return PayloadIntelClaim{}, err
	}
	return out, nil
}

// PayloadIntelClaims returns the operator-confirmed claims for one hash,
// grouped by kind (alphabetically) and newest first within each kind. The
// read is bounded by the per-kind cap the writer enforces.
func (s *Store) PayloadIntelClaims(sha string) ([]PayloadIntelClaim, error) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if sha == "" {
		return nil, nil
	}
	if err := s.ensurePayloadIntelTable(); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`
SELECT sha256, claim_type, value, source, created_at
FROM payload_intel_claims
WHERE sha256=?
ORDER BY claim_type ASC, id DESC
LIMIT ?`, sha, 2*payloadIntelClaimCap)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PayloadIntelClaim
	for rows.Next() {
		var (
			claim   PayloadIntelClaim
			created string
		)
		if err := rows.Scan(&claim.SHA256, &claim.Type, &claim.Value, &claim.Source, &created); err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, err
		}
		claim.CreatedAt = t.UTC()
		out = append(out, claim)
	}
	return out, rows.Err()
}

func isPayloadIntelSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}

// validPayloadIntelClaimText accepts valid UTF-8 up to max runes with no control
// characters. Multiline claims are deliberately excluded: these are short
// labels, not analyst prose.
func validPayloadIntelClaimText(s string, max int) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// validPayloadIntelReportReference requires an absolute http(s) URL with a host and no
// embedded credentials. It is stored as inert text and never fetched.
func validPayloadIntelReportReference(s string) bool {
	if !validPayloadIntelClaimText(s, 2048) {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return u.Host != "" && u.User == nil
}

// NOTE: there is deliberately no exported PurgePayloadIntel* helper. Ageing
// this cache out happens inside MaintenancePurge's single transaction (next to
// the other cache deletes) so one writeMu hold covers the whole purge; a
// separate exported helper would be a second, unused way to do it. The
// evidence tables are intentionally not cache rows: retention ages out the
// provider cache, while the bounded change history and operator-confirmed
// claims are kept as evidence.
