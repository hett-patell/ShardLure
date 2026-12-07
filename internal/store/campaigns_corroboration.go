package store

import (
	"context"
	"encoding/json"
	"time"
)

// CampaignObservedLinks counts distinct values shared by at least two stored
// member actor clusters. Neither a fingerprint nor an actor cluster identifies
// an operator; the counts describe only observed links in the grouping.
type CampaignObservedLinks struct {
	SSHKeys  int `json:"ssh_key,omitempty"`
	Payloads int `json:"payload,omitempty"`
	Scripts  int `json:"script,omitempty"`
}

// The worker marshals exported Go fields as Kind and Value. Accept the
// lower-case spellings too, and treat invalid reason arrays as empty.
const campaignReasonsJoin = `JOIN json_each(CASE WHEN json_valid(m.reasons) THEN m.reasons END) r
  ON typeof(r.key)='integer' AND r.type='object'`

// SQLite can push the value expression ahead of the virtual table's type
// constraint. Guard the JSON text itself before any path extraction.
const campaignReasonObject = `CASE WHEN json_valid(r.value) AND r.type='object' THEN r.value END`
const campaignReasonKind = `COALESCE(json_extract(` + campaignReasonObject + `, '$.Kind'), json_extract(` + campaignReasonObject + `, '$.kind'))`
const campaignReasonValue = `COALESCE(json_extract(` + campaignReasonObject + `, '$.Value'), json_extract(` + campaignReasonObject + `, '$.value'))`

// Correlate by campaign ID (the membership key prefix), not the display
// anchor or the detail member cap. COUNT(DISTINCT actor_id) removes duplicate
// reasons; the outer count counts shared values, not actor/value pairs.
const campaignObservedLinksColumn = `(SELECT json_group_object(evidence_kind, n) FROM (
  SELECT evidence_kind, COUNT(*) AS n FROM (
    SELECT ` + campaignReasonKind + ` AS evidence_kind, ` + campaignReasonValue + ` AS evidence_value
    FROM campaign_members m ` + campaignReasonsJoin + `
    WHERE m.campaign_id=c.id AND m.actor_id<>'' AND evidence_kind IN ('ssh_key','payload','script')
      AND typeof(evidence_value)='text' AND evidence_value<>''
    GROUP BY evidence_kind, evidence_value HAVING COUNT(DISTINCT m.actor_id)>=2
  ) GROUP BY evidence_kind
))`

func scanCampaignSummaryWithLinks(sc interface{ Scan(...any) error }, extra ...any) (CampaignSummary, error) {
	var links string
	c, err := scanCampaignSummary(sc, append([]any{&links}, extra...)...)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal([]byte(links), &c.ObservedLinks)
	return c, err
}

// BehaviorLead summarizes repeated exact-script behavior in currently settled,
// unassigned sessions. SupportingPayloads counts recorded exact file hashes
// seen from at least two IPs within those same sessions, not verified operators
// or campaign links.
type BehaviorLead struct {
	Fingerprint                               string
	Sessions, IPs, Actors, SupportingPayloads int
	FirstSeen, LastSeen                       time.Time
}

// Scope by the most recent script activity in each session, using the date
// index. Assignment checks use indexed script values and per-session evidence,
// not raw events or actor membership alone. A reason can be used by a campaign
// without an unambiguous campaign_ids owner, so also honor such reasons for
// the particular actor and value. An actor's unrelated sessions still qualify.
const behaviorLeadsQuery = `WITH scoped AS MATERIALIZED (
  SELECT ss.fingerprint, ss.session_id, ss.actor_id, ss.src_ip, ss.first_seen, ss.last_seen
  FROM session_scripts ss INDEXED BY idx_session_scripts_last_seen
  CROSS JOIN scripts sc ON sc.fingerprint=ss.fingerprint
  WHERE ss.last_seen BETWEEN ?1 AND ?2
    AND ss.session_id<>'' AND ss.actor_id<>'' AND ss.fingerprint<>''
    AND ss.settled_at<>'' AND ss.updated_at<=ss.settled_at AND sc.distinctive=1
    AND NOT EXISTS (SELECT 1 FROM campaign_ids i WHERE i.kind='script' AND i.value=ss.fingerprint)
    AND NOT EXISTS (
      SELECT 1 FROM campaign_members m ` + campaignReasonsJoin + `
      WHERE m.actor_id=ss.actor_id AND ` + campaignReasonKind + `='script' AND ` + campaignReasonValue + `=ss.fingerprint
    )
    AND NOT EXISTS (
      SELECT 1 FROM campaign_evidence e WHERE e.session_id=ss.session_id AND e.kind IN ('ssh_key','payload') AND (
        EXISTS (SELECT 1 FROM campaign_ids i WHERE i.kind=e.kind AND i.value=e.value)
        OR EXISTS (
          SELECT 1 FROM campaign_members m ` + campaignReasonsJoin + `
          WHERE m.actor_id=ss.actor_id AND ` + campaignReasonKind + `=e.kind AND ` + campaignReasonValue + `=e.value
        )
      )
    )
), leads AS MATERIALIZED (
  SELECT fingerprint, COUNT(*) AS sessions, COUNT(DISTINCT NULLIF(src_ip,'')) AS ips,
    COUNT(DISTINCT actor_id) AS actors, MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen
  FROM scoped GROUP BY fingerprint HAVING COUNT(*)>=2
  ORDER BY sessions DESC, last_seen DESC, fingerprint LIMIT ?3
), payloads AS (
  SELECT u.fingerprint, e.value FROM scoped u JOIN leads l ON l.fingerprint=u.fingerprint
  CROSS JOIN campaign_evidence e
  WHERE e.session_id=u.session_id AND e.kind='payload' AND e.value<>'' AND e.value<>?4
  GROUP BY u.fingerprint, e.value HAVING COUNT(DISTINCT NULLIF(u.src_ip,''))>=2
)
SELECT l.fingerprint, l.sessions, l.ips, l.actors, l.first_seen, l.last_seen, COUNT(p.value)
FROM leads l LEFT JOIN payloads p ON p.fingerprint=l.fingerprint
GROUP BY l.fingerprint ORDER BY l.sessions DESC, l.last_seen DESC, l.fingerprint`

func (s *Store) ListBehaviorLeads(ctx context.Context, since, until time.Time, limit int) ([]BehaviorLead, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	const emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	rows, err := s.db.QueryContext(ctx, behaviorLeadsQuery, formatFixedUTC(since), formatFixedUTC(until), limit, emptyPayloadSHA256)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BehaviorLead
	for rows.Next() {
		var lead BehaviorLead
		var first, last string
		if err := rows.Scan(&lead.Fingerprint, &lead.Sessions, &lead.IPs, &lead.Actors, &first, &last, &lead.SupportingPayloads); err != nil {
			return nil, err
		}
		lead.FirstSeen, lead.LastSeen = parseCampaignTime(first), parseCampaignTime(last)
		out = append(out, lead)
	}
	return out, rows.Err()
}
