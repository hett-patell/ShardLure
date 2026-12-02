package store

import (
	"context"
	"database/sql"
)

const otxSchema = `
CREATE TABLE IF NOT EXISTS otx_submissions (
  campaign_id TEXT NOT NULL PRIMARY KEY,
  title TEXT NOT NULL UNIQUE,
  digest TEXT NOT NULL,
  pulse_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_campaign_aliases_target ON campaign_aliases(new_id, old_id);
CREATE INDEX IF NOT EXISTS idx_campaign_payload_actor ON campaign_evidence(actor_id, value, session_id) WHERE kind='payload';`

// The generated title remains the evidence identity across campaigns and
// older reservations. Persist the actual OTX title separately for recovery.
func migrateOTXDraft(tx *sql.Tx) error {
	hasTitle, err := columnExistsIn(tx, "otx_submissions", "public_title")
	if err != nil {
		return err
	}
	if !hasTitle {
		if _, err := tx.Exec(`ALTER TABLE otx_submissions ADD COLUMN public_title TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_otx_public_title
ON otx_submissions(COALESCE(NULLIF(public_title,''),title))`)
	return err
}

// OTXEvidence is a Cowrie-observed URL/hash pair independently captured in
// quarantine. CapturedAt is the first successful capture time for that pair.
type OTXEvidence struct {
	URL, SHA256, Path, CapturedAt string
	Size                          int64
}

// A payload reason is per member actor, not a license to use all of the
// actor's downloads. Match its exact hash in the same actor's session and
// verify the URL and success event ID from raw Cowrie JSON: the normalized
// kind alone includes .failed, and Command can contain other text. Match the
// independent fetch on both URL and hash so a rotated payload cannot lend
// provenance to another variant of the URL.
const otxEvidenceQuery = `WITH file_events AS (
  SELECT ce.value AS sha256, CASE WHEN json_valid(e.raw) THEN e.raw END AS raw
  FROM campaigns c
  JOIN campaign_members m ON m.campaign_id=c.id ` + campaignReasonsJoin + `
  CROSS JOIN campaign_evidence ce INDEXED BY idx_campaign_payload_actor
    ON ce.actor_id=m.actor_id AND ce.kind='payload' AND ce.value=` + campaignReasonValue + `
  CROSS JOIN events e INDEXED BY idx_events_session
    ON e.source='cowrie' AND e.session_id=ce.session_id
  WHERE c.id=?1 AND ` + campaignReasonKind + `='payload'
    AND ce.actor_id<>'' AND ce.session_id<>''
    AND ce.first_seen>=c.first_seen AND (c.last_seen='' OR ce.last_seen<=c.last_seen)
    AND e.actor_id=ce.actor_id AND e.kind='file_download' AND lower(e.sha256)=ce.value
    AND ((e.ts_unix_ns IS NOT NULL AND e.ts BETWEEN ce.first_seen AND ce.last_seen)
      OR (e.ts_unix_ns IS NULL AND julianday(e.ts) BETWEEN julianday(ce.first_seen) AND julianday(ce.last_seen)))
), pairs AS (
  SELECT DISTINCT json_extract(raw, '$.url') AS url, sha256 FROM file_events
  WHERE json_extract(raw, '$.eventid')='cowrie.session.file_download'
    AND json_type(raw, '$.url')='text' AND json_extract(raw, '$.url')<>''
)
SELECT p.url, p.sha256, COALESCE(a.local_path,''), a.last_successful_fetch_at, COALESCE(a.size_bytes,0)
FROM pairs p
CROSS JOIN artifacts a ON a.id=(
  SELECT b.id FROM artifacts b INDEXED BY idx_artifacts_url_epoch
  WHERE b.url=p.url AND b.sha256=p.sha256 AND b.origin='quarantine_fetch'
    AND b.depth=0 AND b.status='fetched' AND julianday(b.last_successful_fetch_at) IS NOT NULL
  ORDER BY julianday(b.last_successful_fetch_at), replace(b.last_successful_fetch_at,'Z',''), b.id LIMIT 1
)
ORDER BY p.url, p.sha256 LIMIT ?2`

// ListOTXEvidence returns at most limit distinct pairs for a canonical campaign
// ID. Capture writers store UTC text; the timestamp tie-breaker retains exact
// fractional order when julianday rounds two captures to the same instant.
func (s *Store) ListOTXEvidence(ctx context.Context, campaignID string, limit int) ([]OTXEvidence, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, otxEvidenceQuery, campaignID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []OTXEvidence
	for rows.Next() {
		var e OTXEvidence
		if err := rows.Scan(&e.URL, &e.SHA256, &e.Path, &e.CapturedAt, &e.Size); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// OTXSubmission is a durable reservation. An empty PulseID means creation has
// not been confirmed, not that it is safe to try again. Neither state expires.
type OTXSubmission struct {
	CampaignID, Title, Digest, PulseID, PublicTitle string
}

// LookupTitle returns the title OTX received, including for pre-editor rows.
func (r OTXSubmission) LookupTitle() string {
	if r.PublicTitle != "" {
		return r.PublicTitle
	}
	return r.Title
}

// Include incoming aliases transitively, since regroup may retire an ID that
// previously reserved a pulse. UNION terminates even on a corrupt alias cycle.
const otxLineageCTE = `lineage(id) AS (
  SELECT id FROM canonical
  UNION
  SELECT a.old_id FROM lineage l CROSS JOIN campaign_aliases a INDEXED BY idx_campaign_aliases_target ON a.new_id=l.id
)`

// GetOTXSubmission looks up a campaign's reservation, including retired IDs
// that now resolve to it. A missing reservation returns sql.ErrNoRows.
func (s *Store) GetOTXSubmission(ctx context.Context, campaignID string) (OTXSubmission, error) {
	return s.FindOTXSubmission(ctx, campaignID, "")
}

// FindOTXSubmission resolves either uniqueness conflict after a failed claim.
// Prefer the canonical ID, then an alias reservation, then the global title
// owner. The returned CampaignID is the stored owner, not the lookup ID.
func (s *Store) FindOTXSubmission(ctx context.Context, campaignID, title string) (OTXSubmission, error) {
	var rec OTXSubmission
	err := s.db.QueryRowContext(ctx, `WITH RECURSIVE chain(id) AS (
  VALUES (?1)
  UNION
  SELECT a.new_id FROM chain f CROSS JOIN campaign_aliases a ON a.old_id=f.id AND a.new_id<>f.id
), canonical(id) AS (
  SELECT f.id FROM chain f WHERE NOT EXISTS (
    SELECT 1 FROM campaign_aliases a WHERE a.old_id=f.id AND a.new_id<>f.id
  )
), `+otxLineageCTE+`, candidates AS (
  SELECT s.campaign_id, s.title, s.digest, s.pulse_id, s.public_title,
         CASE WHEN s.campaign_id=(SELECT id FROM canonical) THEN 0 ELSE 1 END AS priority
  FROM lineage l CROSS JOIN otx_submissions s ON s.campaign_id=l.id
  UNION ALL
  SELECT s.campaign_id, s.title, s.digest, s.pulse_id, s.public_title, 2 FROM otx_submissions s WHERE ?2<>'' AND s.title=?2
)
SELECT campaign_id, title, digest, pulse_id, public_title FROM candidates
ORDER BY priority, pulse_id='', campaign_id LIMIT 1`, campaignID, title).
		Scan(&rec.CampaignID, &rec.Title, &rec.Digest, &rec.PulseID, &rec.PublicTitle)
	return rec, err
}

// ClaimOTXSubmission atomically reserves the current campaign, its generated
// evidence title, and the public lookup title. An aliased ID must be
// re-reviewed. A prior reservation under a retired lineage blocks the claim.
func (s *Store) ClaimOTXSubmission(ctx context.Context, rec OTXSubmission) (bool, error) {
	res, err := s.execWriteContext(ctx, `WITH RECURSIVE canonical(id) AS (
  SELECT ?1 WHERE NOT EXISTS (
    SELECT 1 FROM campaign_aliases a WHERE a.old_id=?1 AND a.new_id<>?1
  )
), `+otxLineageCTE+`
INSERT INTO otx_submissions(campaign_id, title, digest, public_title)
SELECT id, ?2, ?3, ?4 FROM canonical
WHERE NOT EXISTS (SELECT 1 FROM lineage l CROSS JOIN otx_submissions s ON s.campaign_id=l.id)
ON CONFLICT DO NOTHING`, rec.CampaignID, rec.Title, rec.Digest, rec.PublicTitle)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CompleteOTXSubmission records the confirmed pulse only against the exact
// pending reservation. A missing or changed reservation returns sql.ErrNoRows.
func (s *Store) CompleteOTXSubmission(ctx context.Context, rec OTXSubmission, pulseID string) error {
	res, err := s.execWriteContext(ctx, `UPDATE otx_submissions SET pulse_id=?4
WHERE campaign_id=?1 AND title=?2 AND digest=?3 AND pulse_id='' AND ?4<>''`, rec.CampaignID, rec.Title, rec.Digest, pulseID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// ReleaseOTXSubmission removes only the exact pending reservation. The
// caller must have a definite pre-creation rejection; ambiguous outcomes must
// keep the reservation so a retry cannot create a duplicate pulse.
func (s *Store) ReleaseOTXSubmission(ctx context.Context, rec OTXSubmission) error {
	_, err := s.execWriteContext(ctx, `DELETE FROM otx_submissions
WHERE campaign_id=?1 AND title=?2 AND digest=?3 AND pulse_id=''`, rec.CampaignID, rec.Title, rec.Digest)
	return err
}
