package store

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"slices"
	"time"
	"unicode/utf8"
)

const (
	maxCampaignTrailActors      = 512
	maxCampaignTrailBytes       = 1 << 20
	maxCampaignTrailReasons     = 8192
	maxCampaignTrailAnchorBytes = 256
)

// CampaignTrail describes reachability among stored member actors, not the
// worker's session grouping, operator identity, or capture provenance.
type CampaignTrail struct {
	ID             string                 `json:"id"`
	ActorCount     int                    `json:"actorCount"`
	Complete       bool                   `json:"complete"`
	Reason         string                 `json:"reason,omitempty"`
	Anchor         *CampaignTrailValue    `json:"anchor,omitempty"`
	Links          []CampaignTrailLink    `json:"links"`
	BaselineGroups []int                  `json:"baselineGroups"`
	Weakest        *CampaignTrailOmission `json:"weakest,omitempty"`
}

type CampaignTrailValue struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type CampaignTrailLink struct {
	CampaignTrailValue
	Actors    []string `json:"actors"`
	FirstSeen string   `json:"firstSeen,omitempty"`
}

type CampaignTrailOmission struct {
	CampaignTrailValue
	Groups []int `json:"groups"`
}

// GetCampaignTrail reads the canonical campaign and its stored member reasons
// in one snapshot. It does not read captures, evidence inputs, or edit history.
func (s *Store) GetCampaignTrail(ctx context.Context, id string) (CampaignTrail, error) {
	out := CampaignTrail{Links: []CampaignTrailLink{}, BaselineGroups: []int{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	// Follow this ID's alias chain by primary key, not the entire alias table.
	// UNION also terminates a corrupt cycle, which has no canonical endpoint.
	var storedActors int
	var anchorKind, anchorValue sql.NullString
	err = tx.QueryRowContext(ctx, `WITH RECURSIVE lineage(id) AS (
  VALUES (?1)
  UNION
  SELECT a.new_id FROM lineage l CROSS JOIN campaign_aliases a
  ON a.old_id=l.id AND a.new_id<>'' AND a.new_id<>l.id
)
SELECT c.id, c.actors,
       CASE WHEN length(CAST(c.anchor_kind AS BLOB))<=?2 THEN c.anchor_kind END,
       CASE WHEN length(CAST(c.anchor_value AS BLOB))<=?2 THEN c.anchor_value END,
       (SELECT COUNT(*) FROM campaign_members m WHERE m.campaign_id=c.id)
FROM lineage l CROSS JOIN campaigns c ON c.id=l.id
WHERE NOT EXISTS (
  SELECT 1 FROM campaign_aliases a WHERE a.old_id=l.id AND a.new_id<>'' AND a.new_id<>l.id
)`, id, maxCampaignTrailAnchorBytes).Scan(&out.ID, &storedActors, &anchorKind, &anchorValue, &out.ActorCount)
	if err != nil {
		return out, err
	}
	if !anchorKind.Valid || !anchorValue.Valid || !utf8.ValidString(anchorKind.String) ||
		!utf8.ValidString(anchorValue.String) || (anchorKind.String == "") != (anchorValue.String == "") {
		out.Reason = "The stored campaign anchor is invalid or too large to analyze."
		return out, nil
	}
	if anchorKind.String != "" {
		out.Anchor = &CampaignTrailValue{Kind: anchorKind.String, Value: anchorValue.String}
	}
	if storedActors != out.ActorCount {
		out.Reason = "Stored campaign membership is incomplete."
		return out, nil
	}
	if out.ActorCount > maxCampaignTrailActors {
		out.Reason = "This campaign has too many stored members to analyze."
		return out, nil
	}
	if out.ActorCount == 0 {
		out.Complete = true
		return out, nil
	}

	// Exclude oversized individual rows before transferring them. The exact
	// count above makes a skipped row distinguishable from an isolated actor.
	rows, err := tx.QueryContext(ctx, `SELECT actor_id, reasons FROM campaign_members
WHERE campaign_id=? AND length(CAST(actor_id AS BLOB))+length(CAST(reasons AS BLOB))<=?
ORDER BY actor_id`, out.ID, maxCampaignTrailBytes)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	actors := make([]string, 0, out.ActorCount)
	evidence := campaignTrailEvidence{supports: make(map[CampaignTrailValue]campaignTrailSupport)}
	remainingBytes := maxCampaignTrailBytes
	for rows.Next() {
		var actor string
		var raw sql.RawBytes
		if err := rows.Scan(&actor, &raw); err != nil {
			return out, err
		}
		remainingBytes -= len(actor) + len(raw)
		if remainingBytes < 0 {
			out.Reason = "The stored member evidence is too large to analyze."
			return out, nil
		}
		if actor == "" || !utf8.ValidString(actor) {
			out.Reason = "A stored campaign member is invalid."
			return out, nil
		}
		if reason := evidence.add(len(actors), raw); reason != "" {
			out.Reason = reason
			return out, nil
		}
		actors = append(actors, actor)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(actors) != out.ActorCount {
		out.Reason = "The stored member evidence is too large to analyze."
		return out, nil
	}
	evidence.describe(&out, actors)
	return out, nil
}

type campaignTrailSupport struct {
	first, last int
	others      []int
	firstSeen   time.Time
}

type campaignTrailEvidence struct {
	supports map[CampaignTrailValue]campaignTrailSupport
	reasons  int
}

func (e *campaignTrailEvidence) add(actor int, raw []byte) string {
	const invalid = "Stored member evidence is missing or invalid."
	if !utf8.Valid(raw) {
		return invalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return invalid
	}
	for dec.More() {
		if e.reasons == maxCampaignTrailReasons {
			return "There are too many stored member reasons to analyze."
		}
		e.reasons++
		var reason struct {
			CampaignTrailValue
			FirstSeen time.Time `json:"firstSeen"`
		}
		if err := dec.Decode(&reason); err != nil || reason.Kind == "" {
			return invalid
		}
		switch reason.Kind {
		case "script", "payload", "ssh_key":
		default:
			continue // Labels and contextual identifiers are not linking evidence.
		}
		if reason.Value == "" {
			return invalid
		}
		key := reason.CampaignTrailValue
		support, ok := e.supports[key]
		if !ok {
			support.first, support.last = actor, actor
		} else if support.last != actor {
			support.last = actor
			support.others = append(support.others, actor)
		}
		if !reason.FirstSeen.IsZero() && (support.firstSeen.IsZero() || reason.FirstSeen.Before(support.firstSeen)) {
			support.firstSeen = reason.FirstSeen
		}
		e.supports[key] = support
	}
	if token, err := dec.Token(); err != nil || token != json.Delim(']') {
		return invalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalid
	}
	return ""
}

func (e *campaignTrailEvidence) describe(out *CampaignTrail, actors []string) {
	keys := make([]CampaignTrailValue, 0, len(e.supports))
	for key, support := range e.supports {
		if len(support.others) != 0 {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b CampaignTrailValue) int {
		if n := cmp.Compare(a.Kind, b.Kind); n != 0 {
			return n
		}
		return cmp.Compare(a.Value, b.Value)
	})

	out.Links = make([]CampaignTrailLink, 0, len(keys))
	weakest := -1
	for i, key := range keys {
		support := e.supports[key]
		link := CampaignTrailLink{CampaignTrailValue: key, Actors: make([]string, 1, 1+len(support.others))}
		link.Actors[0] = actors[support.first]
		for _, actor := range support.others {
			link.Actors = append(link.Actors, actors[actor])
		}
		if !support.firstSeen.IsZero() {
			link.FirstSeen = support.firstSeen.UTC().Format(time.RFC3339Nano)
		}
		if weakest < 0 || weakerCampaignTrailLink(link, out.Links[weakest]) {
			weakest = i
		}
		out.Links = append(out.Links, link)
	}
	out.BaselineGroups = e.groups(len(actors), keys, -1)
	if weakest >= 0 {
		out.Weakest = &CampaignTrailOmission{CampaignTrailValue: keys[weakest], Groups: e.groups(len(actors), keys, weakest)}
	}
	out.Complete = true
}

// Exact scripts are ranked lower than file hashes and keys. When confidence
// and support tie, describe's stable kind/value order decides what to omit.
func weakerCampaignTrailLink(a, b CampaignTrailLink) bool {
	if (a.Kind == "script") != (b.Kind == "script") {
		return a.Kind == "script"
	}
	return len(a.Actors) < len(b.Actors)
}

func (e *campaignTrailEvidence) groups(actorCount int, keys []CampaignTrailValue, omit int) []int {
	// A root stores the negative size of its group; other entries are parents.
	parents := make([]int, actorCount)
	for i := range parents {
		parents[i] = -1
	}
	root := func(i int) int {
		for parents[i] >= 0 {
			i = parents[i]
		}
		return i
	}
	for i, key := range keys {
		if i == omit {
			continue
		}
		support := e.supports[key]
		a := root(support.first)
		for _, actor := range support.others {
			b := root(actor)
			if a == b {
				continue
			}
			if parents[a] > parents[b] {
				a, b = b, a
			}
			parents[a] += parents[b]
			parents[b] = a
		}
	}
	groups := make([]int, 0, actorCount)
	for _, p := range parents {
		if p < 0 {
			groups = append(groups, -p)
		}
	}
	slices.SortFunc(groups, func(a, b int) int { return cmp.Compare(b, a) })
	return groups
}
