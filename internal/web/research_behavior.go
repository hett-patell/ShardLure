package web

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// researchCoverageReader is the slice of *store.Store this view needs. Keeping
// it narrow makes the missing-coverage behaviour (false, nil) explicit and
// testable without a synthetic durable-sampling setup.
type researchCoverageReader interface {
	ResearchCoveredCowrie(ctx context.Context, since, until time.Time) (bool, error)
	ResearchCoverageEpoch(ctx context.Context, source models.Source, since, until time.Time) (string, bool, error)
}

// researchComparisonWindows trims a selected range to complete UTC hours and
// splits it into two equal, contiguous windows. Dropping the partial current
// hour is deliberate: an hour still being written is not a comparable
// observation window, and a "no future" view must not count events after now.
func researchComparisonWindows(since, until, now time.Time) (currentSince, currentUntil, priorSince, priorUntil time.Time, ok bool) {
	until = until.UTC().Truncate(time.Hour)
	now = now.UTC().Truncate(time.Hour)
	if until.After(now) {
		until = now
	}
	since = since.UTC().Truncate(time.Hour)
	if !since.Before(until) {
		return
	}
	hours := int(until.Sub(since) / time.Hour)
	if hours < 2 {
		return
	}
	half := time.Duration(hours/2) * time.Hour
	currentUntil = until
	currentSince = until.Add(-half)
	priorUntil = currentSince
	priorSince = priorUntil.Add(-half)
	ok = true
	return
}

// researchCoverage is the missing-coverage seam used by tests. Production
// resolves it to researchCoveredCowrie.
var researchCoverage = researchCoveredCowrie

// researchCoverageEpoch is the cross-window comparability seam. One call over
// both windows catches an epoch boundary that two individually covered windows
// would falsely accept.
var researchCoverageEpoch = func(ctx context.Context, src researchCoverageReader, since, until time.Time) (bool, error) {
	_, covered, err := src.ResearchCoverageEpoch(ctx, models.SourceCowrie, since, until)
	return covered, err
}

// researchCoveredCowrie chunks the coverage query well below the durable
// series' 7-day limit. Both chunks and the caller's windows are whole hours, so
// every boundary stays on a 5-minute bucket edge.
func researchCoveredCowrie(ctx context.Context, src researchCoverageReader, since, until time.Time) (bool, error) {
	const chunk = 24 * time.Hour
	for cursor := since; cursor.Before(until); {
		end := cursor.Add(chunk)
		if end.After(until) {
			end = until
		}
		covered, err := src.ResearchCoveredCowrie(ctx, cursor, end)
		if err != nil {
			return false, err
		}
		if !covered {
			return false, nil
		}
		cursor = end
	}
	return true, nil
}

type researchChange struct {
	Label, Confidence, Basis string
	rank                     int
}

// researchClassifyChange names only what the two counts can support. Returning
// and rising labels require BOTH windows covered; a gap is never relabelled as
// quiet or as emergence. Common (non-distinctive) scripts never become named
// campaign evidence from this view.
func researchClassifyChange(cur, prior, curSources, priorSources int, firstSeen, currentSince, priorSince time.Time, compatible, curCovered, priorCovered, distinctive bool, curTotal, priorTotal int) researchChange {
	if !compatible {
		return researchChange{Label: "comparison unavailable (script rebuild in progress)", Confidence: "low",
			Basis: "fingerprints/families may span two normaliser versions; no new/returning/rising claim", rank: 1}
	}
	if firstSeen.IsZero() {
		return researchChange{Label: "comparison unavailable (no retained first-seen)", Confidence: "low",
			Basis: "cannot distinguish new, returning or rising without a retained first observation", rank: 1}
	}
	if !distinctive {
		switch {
		case prior == 0 && !firstSeen.Before(currentSince):
			return researchChange{Label: "new common behavior (not corroborated)", Confidence: "low",
				Basis: "common exact script; retained observation began in the current window", rank: 3}
		case prior > 0 && cur > prior:
			return researchChange{Label: "rising common behavior (not corroborated)", Confidence: "low",
				Basis: "common exact script; prevalence rose but it is not unusual corroboration", rank: 3}
		default:
			return researchChange{Label: "common high-volume behavior", Confidence: "low",
				Basis: "not a distinctive script; shown separately from unusual changes", rank: 4}
		}
	}
	if !firstSeen.Before(currentSince) {
		confidence := "low"
		if cur >= 2 && curSources >= 2 {
			confidence = "moderate"
		}
		return researchChange{Label: "new within retained history", Confidence: confidence,
			Basis: "first retained observation is in the current window; NOT new globally", rank: 0}
	}
	if prior == 0 {
		if !curCovered || !priorCovered {
			return researchChange{Label: "returning check unavailable (coverage not comparable)", Confidence: "low",
				Basis: "absence in the prior window cannot be read as quiet without verified comparable coverage", rank: 1}
		}
		confidence := "low"
		if cur >= 2 && curSources >= 2 {
			confidence = "moderate"
		}
		return researchChange{Label: "returning after covered quiet", Confidence: confidence,
			Basis: "observed before the prior window, absent there with both windows covered", rank: 0}
	}
	if !curCovered || !priorCovered {
		return researchChange{Label: "prevalence comparison unavailable (coverage not comparable)", Confidence: "low",
			Basis: "a raw count change is not a rate change while coverage has gaps or changes epoch", rank: 1}
	}
	rising := cur >= prior+2
	if rising && curTotal > 0 && priorTotal > 0 {
		rising = float64(cur)/float64(curTotal) >= 1.5*float64(prior)/float64(priorTotal)
	}
	if rising {
		confidence := "low"
		if curSources >= 2 && cur >= 2 {
			confidence = "moderate"
		}
		return researchChange{Label: "rising prevalence", Confidence: confidence,
			Basis: "current share of settled sessions is at least 1.5x the prior window", rank: 0}
	}
	return researchChange{Label: "steady", Confidence: "low",
		Basis: "no prevalence increase above the comparison threshold", rank: 4}
}

func researchTimeCell(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format("2006-01-02 15:04Z")
}

func researchCoverageCell(covered bool) string {
	if covered {
		return "covered"
	}
	return "not covered (unknown)"
}

// handleResearchBehavior is GET /api/intel/research/behavior. It is a
// retrospective, read-only comparison; it does not name new campaigns, export
// command text, or write actor/campaign/vetting state.
func (s *Server) handleResearchBehavior(w http.ResponseWriter, r *http.Request) {
	since, until := researchWindow(r)
	currentSince, currentUntil, priorSince, priorUntil, ok := researchComparisonWindows(since, until, time.Now())
	if !ok {
		writeResearch(w, researchResponse{Note: "Select at least two complete UTC hours. No future or partial hour is counted; no comparison was attempted."})
		return
	}
	coverageComparable, err := researchCoverageEpoch(r.Context(), s.st, priorSince, currentUntil)
	if err != nil {
		httpError(w, "research_behavior", err, http.StatusInternalServerError)
		return
	}
	curCovered, priorCovered := coverageComparable, coverageComparable
	if !coverageComparable {
		curCovered, err = researchCoverage(r.Context(), s.st, currentSince, currentUntil)
		if err != nil {
			httpError(w, "research_behavior", err, http.StatusInternalServerError)
			return
		}
		priorCovered, err = researchCoverage(r.Context(), s.st, priorSince, priorUntil)
		if err != nil {
			httpError(w, "research_behavior", err, http.StatusInternalServerError)
			return
		}
	}
	comparison, err := s.st.ResearchBehaviorComparison(r.Context(), currentSince, currentUntil, priorSince, priorUntil, 100)
	if err != nil {
		httpError(w, "research_behavior", err, http.StatusInternalServerError)
		return
	}

	note := "Read-only retrospective comparison of settled Cowrie script sessions. 'New' means first observed within retained history, never new globally. Returning and rising labels require verified coverage of both complete UTC windows. Family change rows require a materialised script_families row; the family denominator also counts assignments not yet materialised. No commands, credentials or campaign assignments are exported."
	comparableCur, comparablePrior := curCovered && coverageComparable, priorCovered && coverageComparable
	if !coverageComparable {
		if curCovered && priorCovered {
			note += " Cowrie coverage changes epoch between the matched windows: returning/prevalence checks are unavailable rather than compared across epochs."
		} else {
			note += " Cowrie coverage is incomplete for at least one window: returning/prevalence checks are shown as unavailable instead of treating a gap as quiet."
		}
	}
	if comparison.ScriptRebuild {
		note += " A script normaliser rebuild is still carrying old fingerprints: change labels are suppressed until one common version is comparable."
	}

	curCoverageCell, priorCoverageCell := researchCoverageCell(curCovered), researchCoverageCell(priorCovered)
	if curCovered && priorCovered && !coverageComparable {
		curCoverageCell, priorCoverageCell = "covered (epoch mismatch)", "covered (epoch mismatch)"
	}
	windows := researchTable{
		Title:   "Comparison windows",
		Columns: []string{"Source", "Window", "Start (UTC)", "End (UTC)", "Complete hours", "Cowrie coverage", "Settled sessions", "Exact scripts", "Families"},
	}
	windows.Rows = append(windows.Rows,
		researchRow{Cells: []string{"cowrie", "current", researchTimeCell(currentSince), researchTimeCell(currentUntil),
			strconv.Itoa(int(currentUntil.Sub(currentSince) / time.Hour)), curCoverageCell,
			strconv.Itoa(comparison.Current.Sessions), strconv.Itoa(comparison.Current.Scripts), strconv.Itoa(comparison.Current.Families)}},
		researchRow{Cells: []string{"cowrie", "prior", researchTimeCell(priorSince), researchTimeCell(priorUntil),
			strconv.Itoa(int(priorUntil.Sub(priorSince) / time.Hour)), priorCoverageCell,
			strconv.Itoa(comparison.Prior.Sessions), strconv.Itoa(comparison.Prior.Scripts), strconv.Itoa(comparison.Prior.Families)}},
	)

	type scriptLead struct {
		row  researchRow
		rank int
		cur  int
		id   string
	}
	var scriptLeads []scriptLead
	for _, o := range comparison.Scripts {
		c := researchClassifyChange(o.CurrentSessions, o.PriorSessions, o.CurrentSources, o.PriorSources,
			o.FirstSeen, currentSince, priorSince, !comparison.ScriptRebuild, comparableCur, comparablePrior, o.Distinctive,
			comparison.Current.Sessions, comparison.Prior.Sessions)
		if c.rank >= 4 {
			continue
		}
		family := o.Family
		if family == "" {
			family = "unassigned"
		}
		row := researchRow{
			Cells: []string{c.Label, c.Confidence, strconv.Itoa(o.CurrentSessions), strconv.Itoa(o.PriorSessions),
				strconv.Itoa(o.CurrentSources), strconv.Itoa(o.PriorSources), family,
				researchTimeCell(o.FirstSeen), researchTimeCell(o.LastSeen), c.Basis},
			Script:  o.Fingerprint,
			Session: o.RepresentativeSession,
		}
		scriptLeads = append(scriptLeads, scriptLead{row: row, rank: c.rank, cur: o.CurrentSessions, id: o.Fingerprint})
	}
	sort.SliceStable(scriptLeads, func(i, j int) bool {
		if scriptLeads[i].rank != scriptLeads[j].rank {
			return scriptLeads[i].rank < scriptLeads[j].rank
		}
		if scriptLeads[i].cur != scriptLeads[j].cur {
			return scriptLeads[i].cur > scriptLeads[j].cur
		}
		return scriptLeads[i].id < scriptLeads[j].id
	})
	scripts := researchTable{
		Title:   "Exact script behavior",
		Columns: []string{"Change", "Confidence", "Sessions now", "Sessions prior", "Sources now", "Sources prior", "Family", "First seen (retained)", "Last seen", "Basis"},
	}
	for i := range scriptLeads {
		if i == 25 {
			break
		}
		scripts.Rows = append(scripts.Rows, scriptLeads[i].row)
	}

	type familyLead struct {
		row  researchRow
		rank int
		cur  int
		id   string
	}
	var familyLeads []familyLead
	for _, o := range comparison.Families {
		c := researchClassifyChange(o.CurrentSessions, o.PriorSessions, o.CurrentSources, o.PriorSources,
			o.FirstSeen, currentSince, priorSince, !comparison.ScriptRebuild, comparableCur, comparablePrior, o.Distinctive,
			comparison.Current.Sessions, comparison.Prior.Sessions)
		if c.rank >= 4 {
			continue
		}
		row := researchRow{
			Cells: []string{c.Label, c.Confidence, strconv.Itoa(o.CurrentSessions), strconv.Itoa(o.PriorSessions),
				strconv.Itoa(o.CurrentSources), strconv.Itoa(o.PriorSources), strconv.Itoa(o.CurrentScripts), strconv.Itoa(o.PriorScripts),
				researchTimeCell(o.FirstSeen), researchTimeCell(o.LastSeen), c.Basis},
			Script:  o.RepresentativeScript,
			Session: o.RepresentativeSession,
		}
		familyLeads = append(familyLeads, familyLead{row: row, rank: c.rank, cur: o.CurrentSessions, id: o.Family})
	}
	sort.SliceStable(familyLeads, func(i, j int) bool {
		if familyLeads[i].rank != familyLeads[j].rank {
			return familyLeads[i].rank < familyLeads[j].rank
		}
		if familyLeads[i].cur != familyLeads[j].cur {
			return familyLeads[i].cur > familyLeads[j].cur
		}
		return familyLeads[i].id < familyLeads[j].id
	})
	families := researchTable{
		Title:   "Family behavior",
		Columns: []string{"Change", "Confidence", "Sessions now", "Sessions prior", "Sources now", "Sources prior", "Scripts now", "Scripts prior", "First seen (retained)", "Last seen", "Basis"},
	}
	for i := range familyLeads {
		if i == 25 {
			break
		}
		families.Rows = append(families.Rows, familyLeads[i].row)
	}

	if len(scripts.Rows) == 0 && len(families.Rows) == 0 {
		note += " No settled script change met the comparison thresholds in these windows."
	}
	writeResearch(w, researchResponse{Note: note, Tables: []researchTable{windows, scripts, families}})
}
