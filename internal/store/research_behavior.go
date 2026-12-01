package store

import (
	"context"
	"errors"
	"time"
)

// ResearchBehaviorComparison is read-only evidence for the behavior-brief
// route. It compares two matched observation windows of SETTLED Cowrie script
// sessions. It never returns command text, credentials, or a claim that a
// script/family is new globally: first_seen is the first observation retained
// in this database.
type ResearchBehaviorComparison struct {
	Current, Prior ResearchBehaviorDenominator
	Scripts        []ResearchScriptOccurrence
	Families       []ResearchFamilyOccurrence
	// ScriptRebuild reports that the version-carry table still has rows: a
	// normaliser reset is in progress, so fingerprints/families may span two
	// versions and change labels are not comparable.
	ScriptRebuild bool
}

// ResearchBehaviorDenominator is the population each rate is compared against.
type ResearchBehaviorDenominator struct {
	Sessions int
	Scripts  int
	Families int
}

// ResearchScriptOccurrence aggregates one exact script fingerprint across the
// two windows. CurrentSources/PriorSources count distinct non-empty src_ip
// values, not actors or operators.
type ResearchScriptOccurrence struct {
	Fingerprint                    string
	Family                         string
	Distinctive                    bool
	CurrentSessions, PriorSessions int
	CurrentSources, PriorSources   int
	FirstSeen, LastSeen            time.Time
	RepresentativeSession          string
}

// ResearchFamilyOccurrence aggregates one stable script family. The family
// must still have a materialised script_families row; family first_seen is the
// first observation the family layer retains for that grouping.
type ResearchFamilyOccurrence struct {
	Family                         string
	Distinctive                    bool
	CurrentSessions, PriorSessions int
	CurrentSources, PriorSources   int
	CurrentScripts, PriorScripts   int
	FirstSeen, LastSeen            time.Time
	RepresentativeScript           string
	RepresentativeSession          string
}

func researchWindowErr(currentSince, currentUntil, priorSince, priorUntil time.Time) error {
	if !priorSince.Before(priorUntil) || !currentSince.Before(currentUntil) {
		return errors.New("research behavior: empty comparison window")
	}
	if priorUntil.After(currentSince) {
		return errors.New("research behavior: overlapping comparison windows")
	}
	if !priorUntil.Equal(currentSince) {
		return errors.New("research behavior: windows must be contiguous")
	}
	return nil
}

// ResearchBehaviorComparison loads the two windows in one call. limit caps the
// per-table row count; callers display their own smaller bound. All reads are
// indexed by session_scripts.last_seen/script family, and none touch raw event
// rows.
func (s *Store) ResearchBehaviorComparison(ctx context.Context, currentSince, currentUntil, priorSince, priorUntil time.Time, limit int) (ResearchBehaviorComparison, error) {
	if err := researchWindowErr(currentSince, currentUntil, priorSince, priorUntil); err != nil {
		return ResearchBehaviorComparison{}, err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out ResearchBehaviorComparison
	var err error
	if out.Current, err = s.researchScriptDenominator(ctx, currentSince, currentUntil); err != nil {
		return out, err
	}
	if out.Prior, err = s.researchScriptDenominator(ctx, priorSince, priorUntil); err != nil {
		return out, err
	}
	var carry int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM script_version_carry`).Scan(&carry); err != nil {
		return out, err
	}
	out.ScriptRebuild = carry > 0
	if out.Scripts, err = s.researchScriptOccurrences(ctx, currentSince, currentUntil, priorSince, priorUntil, limit); err != nil {
		return out, err
	}
	if out.Families, err = s.researchFamilyOccurrences(ctx, currentSince, currentUntil, priorSince, priorUntil, limit); err != nil {
		return out, err
	}
	return out, nil
}

// Settled means the session-level script aggregate has been finalised and has
// not been touched since. Unsettled or reassigned sessions are excluded from
// both windows, so a late-arriving command cannot move a session between
// windows after it was counted.
const researchSettledScriptPredicate = `ss.settled_at<>'' AND ss.updated_at<=ss.settled_at
  AND ss.fingerprint<>'' AND ss.session_id<>'' AND ss.actor_id<>''`

func (s *Store) researchScriptDenominator(ctx context.Context, since, until time.Time) (ResearchBehaviorDenominator, error) {
	var d ResearchBehaviorDenominator
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT ss.session_id), COUNT(DISTINCT ss.fingerprint)
FROM session_scripts ss INDEXED BY idx_session_scripts_last_seen
WHERE ss.last_seen>=? AND ss.last_seen<? AND `+researchSettledScriptPredicate,
		formatFixedUTC(since), formatFixedUTC(until)).Scan(&d.Sessions, &d.Scripts)
	if err != nil {
		return d, err
	}
	return d, s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT sc.family)
FROM session_scripts ss INDEXED BY idx_session_scripts_last_seen
JOIN scripts sc ON sc.fingerprint=ss.fingerprint
WHERE ss.last_seen>=? AND ss.last_seen<? AND sc.family<>'' AND `+researchSettledScriptPredicate,
		formatFixedUTC(since), formatFixedUTC(until)).Scan(&d.Families)
}

const researchScriptOccurrenceQuery = `WITH scoped AS MATERIALIZED (
  SELECT ss.fingerprint, ss.session_id, ss.src_ip, ss.last_seen,
    CASE WHEN ss.last_seen>=?1 THEN 1 ELSE 0 END AS current
  FROM session_scripts ss INDEXED BY idx_session_scripts_last_seen
  WHERE ss.last_seen>=?3 AND ss.last_seen<?2 AND (ss.last_seen>=?1 OR ss.last_seen<?4) AND ` + researchSettledScriptPredicate + `
)
SELECT sc.fingerprint, sc.family, sc.distinctive, sc.first_seen, MAX(s.last_seen),
  SUM(s.current) AS current_sessions, SUM(1-s.current) AS prior_sessions,
  COUNT(DISTINCT CASE WHEN s.current=1 AND s.src_ip<>'' THEN s.src_ip END),
  COUNT(DISTINCT CASE WHEN s.current=0 AND s.src_ip<>'' THEN s.src_ip END),
  COALESCE(MAX(CASE WHEN s.current=1 THEN s.session_id END),'')
FROM scoped s JOIN scripts sc ON sc.fingerprint=s.fingerprint
GROUP BY sc.fingerprint, sc.family, sc.distinctive, sc.first_seen
HAVING SUM(s.current)>0
ORDER BY current_sessions DESC, MAX(s.last_seen) DESC, sc.fingerprint ASC
LIMIT ?5`

func (s *Store) researchScriptOccurrences(ctx context.Context, currentSince, currentUntil, priorSince, priorUntil time.Time, limit int) ([]ResearchScriptOccurrence, error) {
	rows, err := s.db.QueryContext(ctx, researchScriptOccurrenceQuery,
		formatFixedUTC(currentSince), formatFixedUTC(currentUntil), formatFixedUTC(priorSince), formatFixedUTC(priorUntil), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResearchScriptOccurrence
	for rows.Next() {
		var o ResearchScriptOccurrence
		var first, last string
		var distinctive int
		if err := rows.Scan(&o.Fingerprint, &o.Family, &distinctive, &first, &last,
			&o.CurrentSessions, &o.PriorSessions, &o.CurrentSources, &o.PriorSources, &o.RepresentativeSession); err != nil {
			return nil, err
		}
		o.Distinctive = distinctive == 1
		o.FirstSeen, o.LastSeen = parseCampaignTime(first), parseCampaignTime(last)
		out = append(out, o)
	}
	return out, rows.Err()
}

const researchFamilyOccurrenceQuery = `WITH scoped AS MATERIALIZED (
  SELECT sc.family, sc.fingerprint, ss.session_id, ss.src_ip, ss.last_seen,
    CASE WHEN ss.last_seen>=?1 THEN 1 ELSE 0 END AS current
  FROM session_scripts ss INDEXED BY idx_session_scripts_last_seen
  JOIN scripts sc ON sc.fingerprint=ss.fingerprint
  WHERE ss.last_seen>=?3 AND ss.last_seen<?2 AND (ss.last_seen>=?1 OR ss.last_seen<?4) AND sc.family<>'' AND ` + researchSettledScriptPredicate + `
)
SELECT f.family, f.distinctive, f.first_seen, MAX(s.last_seen),
  COUNT(DISTINCT CASE WHEN s.current=1 THEN s.session_id END),
  COUNT(DISTINCT CASE WHEN s.current=0 THEN s.session_id END),
  COUNT(DISTINCT CASE WHEN s.current=1 AND s.src_ip<>'' THEN s.src_ip END),
  COUNT(DISTINCT CASE WHEN s.current=0 AND s.src_ip<>'' THEN s.src_ip END),
  COUNT(DISTINCT CASE WHEN s.current=1 THEN s.fingerprint END),
  COUNT(DISTINCT CASE WHEN s.current=0 THEN s.fingerprint END),
  COALESCE(MAX(CASE WHEN s.current=1 THEN s.fingerprint END),''),
  COALESCE(MAX(CASE WHEN s.current=1 THEN s.session_id END),'')
FROM scoped s JOIN script_families f ON f.family=s.family
GROUP BY f.family, f.distinctive, f.first_seen
HAVING COUNT(DISTINCT CASE WHEN s.current=1 THEN s.session_id END)>0
ORDER BY 5 DESC, MAX(s.last_seen) DESC, f.family ASC
LIMIT ?5`

func (s *Store) researchFamilyOccurrences(ctx context.Context, currentSince, currentUntil, priorSince, priorUntil time.Time, limit int) ([]ResearchFamilyOccurrence, error) {
	rows, err := s.db.QueryContext(ctx, researchFamilyOccurrenceQuery,
		formatFixedUTC(currentSince), formatFixedUTC(currentUntil), formatFixedUTC(priorSince), formatFixedUTC(priorUntil), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResearchFamilyOccurrence
	for rows.Next() {
		var o ResearchFamilyOccurrence
		var first, last string
		var distinctive int
		if err := rows.Scan(&o.Family, &distinctive, &first, &last,
			&o.CurrentSessions, &o.PriorSessions, &o.CurrentSources, &o.PriorSources,
			&o.CurrentScripts, &o.PriorScripts, &o.RepresentativeScript, &o.RepresentativeSession); err != nil {
			return nil, err
		}
		o.Distinctive = distinctive == 1
		o.FirstSeen, o.LastSeen = parseCampaignTime(first), parseCampaignTime(last)
		out = append(out, o)
	}
	return out, rows.Err()
}
