package web

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

type researchAuthHour struct {
	ips        map[string]struct{}
	categories map[string]map[string]struct{}
	events     int
	badUsers   int
	badPass    int
	badKeys    int
}

type researchAuthSourceState struct {
	current     map[time.Time]*researchAuthHour
	priorIPs    map[string]struct{}
	priorCats   map[string]map[string]struct{}
	priorEvents int
	priorHours  map[time.Time]struct{}
}

// researchAuthWave is one contiguous run of active hours for one source. It is
// local aggregate evidence only: no source address or credential is carried
// into the response.
type researchAuthWave struct {
	Source                       string
	Start, End                   time.Time
	ActiveHours, PeakSources     int
	CurrentSources, PriorSources int
	CurrentEvents, PriorEvents   int
	BadUsers, BadPass, BadKeys   int
	Uncommon                     []researchAuthCategoryCount
	Change, Confidence, Basis    string
}

type researchAuthSummary struct {
	Source                                      string
	CurrentHours, CurrentSources, CurrentEvents int
	PriorHours, PriorSources, PriorEvents       int
}

type researchAuthCategoryCount struct {
	Name    string
	Sources int
}

func researchCategoryCell(cats []researchAuthCategoryCount) string {
	if len(cats) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(cats))
	for _, c := range cats {
		parts = append(parts, c.Name+" ("+strconv.Itoa(c.Sources)+" sources)")
	}
	return strings.Join(parts, ", ")
}

func researchAuthSource(states map[string]*researchAuthSourceState, source string) *researchAuthSourceState {
	st := states[source]
	if st == nil {
		st = &researchAuthSourceState{
			current:    map[time.Time]*researchAuthHour{},
			priorIPs:   map[string]struct{}{},
			priorCats:  map[string]map[string]struct{}{},
			priorHours: map[time.Time]struct{}{},
		}
		states[source] = st
	}
	return st
}

func researchAuthAddHour(st *researchAuthSourceState, b store.ResearchAuthBucket, current bool) {
	if current {
		hour := st.current[b.Hour]
		if hour == nil {
			hour = &researchAuthHour{ips: map[string]struct{}{}, categories: map[string]map[string]struct{}{}}
			st.current[b.Hour] = hour
		}
		hour.ips[b.SrcIP] = struct{}{}
		cats := hour.categories[b.Category]
		if cats == nil {
			cats = map[string]struct{}{}
			hour.categories[b.Category] = cats
		}
		cats[b.SrcIP] = struct{}{}
		hour.events += b.Events
		hour.badUsers += b.BadUsers
		hour.badPass += b.BadPass
		hour.badKeys += b.BadKeys
		return
	}
	st.priorIPs[b.SrcIP] = struct{}{}
	st.priorEvents += b.Events
	st.priorHours[b.Hour] = struct{}{}
	cats := st.priorCats[b.Category]
	if cats == nil {
		cats = map[string]struct{}{}
		st.priorCats[b.Category] = cats
	}
	cats[b.SrcIP] = struct{}{}
}

func researchAuthUncommon(priorCats map[string]map[string]struct{}, priorSources int, current map[string]map[string]struct{}, controlSparse bool) (uncommon, common []researchAuthCategoryCount) {
	for name, ips := range current {
		c := researchAuthCategoryCount{Name: name, Sources: len(ips)}
		rare := false
		if !controlSparse && len(ips) >= 2 {
			n := len(priorCats[name])
			rare = n == 0 || n*10 <= priorSources
		}
		if rare {
			uncommon = append(uncommon, c)
		} else {
			common = append(common, c)
		}
	}
	sort.Slice(uncommon, func(i, j int) bool {
		if uncommon[i].Sources != uncommon[j].Sources {
			return uncommon[i].Sources > uncommon[j].Sources
		}
		return uncommon[i].Name < uncommon[j].Name
	})
	sort.Slice(common, func(i, j int) bool {
		if common[i].Sources != common[j].Sources {
			return common[i].Sources > common[j].Sources
		}
		return common[i].Name < common[j].Name
	})
	return uncommon, common
}

// researchAuthWaves turns hourly bucket rows into bounded contiguous clusters
// per source and summarizes the two windows. excluded is the server's admin
// matcher; a nil function excludes nothing.
func researchAuthWaves(buckets []store.ResearchAuthBucket, currentSince, priorSince time.Time, excluded func(string) bool, perSource int) ([]researchAuthWave, []researchAuthSummary) {
	if perSource <= 0 || perSource > 20 {
		perSource = 5
	}
	states := map[string]*researchAuthSourceState{}
	for _, b := range buckets {
		if b.SrcIP == "" || (excluded != nil && excluded(b.SrcIP)) {
			continue
		}
		if b.Hour.Before(priorSince) {
			continue
		}
		st := researchAuthSource(states, b.Source)
		researchAuthAddHour(st, b, !b.Hour.Before(currentSince))
	}

	var waves []researchAuthWave
	var summaries []researchAuthSummary
	names := make([]string, 0, len(states))
	for name := range states {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		st := states[name]
		hours := make([]time.Time, 0, len(st.current))
		for h := range st.current {
			hours = append(hours, h)
		}
		sort.Slice(hours, func(i, j int) bool { return hours[i].Before(hours[j]) })
		var clusters [][]time.Time
		for _, h := range hours {
			if len(clusters) == 0 || h.Sub(clusters[len(clusters)-1][len(clusters[len(clusters)-1])-1]) > time.Hour {
				clusters = append(clusters, []time.Time{h})
				continue
			}
			clusters[len(clusters)-1] = append(clusters[len(clusters)-1], h)
		}

		priorSources := len(st.priorIPs)
		controlSparse := priorSources < 4
		var sourceWaves []researchAuthWave
		for _, cluster := range clusters {
			ips := map[string]struct{}{}
			cats := map[string]map[string]struct{}{}
			var events, badUsers, badPass, badKeys, peak int
			for _, h := range cluster {
				hour := st.current[h]
				peak = max(peak, len(hour.ips))
				events += hour.events
				badUsers += hour.badUsers
				badPass += hour.badPass
				badKeys += hour.badKeys
				for ip := range hour.ips {
					ips[ip] = struct{}{}
				}
				for cat, catIPs := range hour.categories {
					all := cats[cat]
					if all == nil {
						all = map[string]struct{}{}
						cats[cat] = all
					}
					for ip := range catIPs {
						all[ip] = struct{}{}
					}
				}
			}
			uncommon, common := researchAuthUncommon(st.priorCats, priorSources, cats, controlSparse)
			w := researchAuthWave{
				Source: name, Start: cluster[0], End: cluster[len(cluster)-1].Add(time.Hour),
				ActiveHours: len(cluster), PeakSources: peak,
				CurrentSources: len(ips), PriorSources: priorSources,
				CurrentEvents: events, PriorEvents: st.priorEvents,
				BadUsers: badUsers, BadPass: badPass, BadKeys: badKeys,
				Uncommon: uncommon,
			}
			switch {
			case controlSparse:
				w.Change = "control sparse"
				w.Confidence = "low"
				w.Basis = "prior window has fewer than 4 sources; rarity is not classified"
			case len(uncommon) > 0 && len(ips) >= 3:
				w.Change = "spread with uncommon target overlap"
				w.Confidence = "moderate"
				w.Basis = "uncommon target categories: " + researchCategoryCell(uncommon)
			case len(uncommon) > 0:
				w.Change = "limited spread"
				w.Confidence = "low"
				w.Basis = "uncommon overlap needs at least 3 distinct sources"
			default:
				w.Change = "common-only spread"
				w.Confidence = "low"
				w.Basis = "common target categories only: " + researchCategoryCell(common)
			}
			if len(ips) >= 3 && priorSources > 0 && len(ips) >= priorSources*2 {
				w.Change = "rising vs prior; " + w.Change
			}
			if len(ips) <= priorSources && !controlSparse {
				w.Basis += "; not above the prior-window source count"
			}
			sourceWaves = append(sourceWaves, w)
		}
		sort.Slice(sourceWaves, func(i, j int) bool {
			a, b := sourceWaves[i], sourceWaves[j]
			if (a.Confidence == "moderate") != (b.Confidence == "moderate") {
				return a.Confidence == "moderate"
			}
			if len(a.Uncommon) != len(b.Uncommon) {
				return len(a.Uncommon) > len(b.Uncommon)
			}
			if a.CurrentSources != b.CurrentSources {
				return a.CurrentSources > b.CurrentSources
			}
			if a.ActiveHours != b.ActiveHours {
				return a.ActiveHours > b.ActiveHours
			}
			return a.Start.Before(b.Start)
		})
		if len(sourceWaves) > perSource {
			sourceWaves = sourceWaves[:perSource]
		}
		waves = append(waves, sourceWaves...)
		currentHours := 0
		currentEvents := 0
		currentSources := map[string]struct{}{}
		for _, h := range st.current {
			currentHours++
			currentEvents += h.events
			for ip := range h.ips {
				currentSources[ip] = struct{}{}
			}
		}
		summaries = append(summaries, researchAuthSummary{
			Source: name, CurrentHours: currentHours, CurrentSources: len(currentSources), CurrentEvents: currentEvents,
			PriorHours: len(st.priorHours), PriorSources: len(st.priorIPs), PriorEvents: st.priorEvents,
		})
	}
	sort.Slice(waves, func(i, j int) bool {
		a, b := waves[i], waves[j]
		if (a.Confidence == "moderate") != (b.Confidence == "moderate") {
			return a.Confidence == "moderate"
		}
		if len(a.Uncommon) != len(b.Uncommon) {
			return len(a.Uncommon) > len(b.Uncommon)
		}
		if a.CurrentSources != b.CurrentSources {
			return a.CurrentSources > b.CurrentSources
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Start.Before(b.Start)
	})
	return waves, summaries
}

// handleResearchAuth is GET /api/intel/research/auth. Metadata-only: it ranks
// local failed-auth clusters per source and never returns a username, password,
// source address or per-address list. Review-only; no actor, campaign,
// blocklist, report or vetting state is changed.
func (s *Server) handleResearchAuth(w http.ResponseWriter, r *http.Request) {
	since, until := researchWindow(r)
	currentSince, currentUntil, priorSince, priorUntil, ok := researchComparisonWindows(since, until, time.Now())
	if !ok {
		writeResearch(w, researchResponse{Note: "Select at least two complete UTC hours. No future or partial hour is counted; no failed-auth comparison was attempted."})
		return
	}
	const bucketCap = 20000
	buckets, truncated, err := s.st.ResearchAuthBuckets(r.Context(), priorSince, currentUntil, bucketCap)
	if err != nil {
		httpError(w, "research_auth", err, http.StatusInternalServerError)
		return
	}
	waves, summaries := researchAuthWaves(buckets, currentSince, priorSince, s.abuseAdmin.Has, 5)

	note := "Metadata-only review of raw failed-auth records (invalid_user + failed_password + failed_publickey), not deduplicated attempts. Counts are local aggregates by hour and a coarse target category; no usernames, passwords, source addresses or address lists are returned. Host sshd (journal) and decoy (Cowrie) counts stay separate. Events without an actor stamp and configured admin addresses are excluded; that is a display convention, not a finding that any source is benign, and accepted activity is never treated as benign by itself. No blocking, campaign merge, report or vetting state is written."
	if truncated {
		note += " Hourly aggregation hit its row cap; spread may be incomplete and every wave is low confidence."
	}

	windows := researchTable{
		Title:   "Failed-auth comparison",
		Columns: []string{"Source", "Current start (UTC)", "Current end (UTC)", "Prior start (UTC)", "Prior end (UTC)", "Active hours now", "Active hours prior", "Sources now", "Sources prior", "Failed records now", "Failed records prior"},
	}
	bySource := make(map[string]researchAuthSummary, len(summaries))
	for _, sm := range summaries {
		bySource[sm.Source] = sm
	}
	// Always print both rows: a zero decoy count is a separate observation,
	// not an omitted source.
	for _, source := range []string{"journal", "cowrie"} {
		sm := bySource[source]
		windows.Rows = append(windows.Rows, researchRow{Cells: []string{
			source, researchTimeCell(currentSince), researchTimeCell(currentUntil), researchTimeCell(priorSince), researchTimeCell(priorUntil),
			strconv.Itoa(sm.CurrentHours), strconv.Itoa(sm.PriorHours), strconv.Itoa(sm.CurrentSources), strconv.Itoa(sm.PriorSources),
			strconv.Itoa(sm.CurrentEvents), strconv.Itoa(sm.PriorEvents),
		}})
	}
	if len(buckets) == 0 {
		note += " No failed-auth records were observed in either complete window."
	}

	columns := []string{"Cluster start (UTC)", "Cluster end (UTC)", "Active hours", "Peak sources/hour", "Distinct sources", "Failed records", "Invalid-user records", "Bad-password records", "Bad-key records", "Uncommon target categories", "Prior sources", "Prior records", "Change", "Confidence", "Basis"}
	tableFor := func(source, title string) researchTable {
		t := researchTable{Title: title, Columns: columns}
		for _, w := range waves {
			if w.Source != source {
				continue
			}
			uncommon := researchCategoryCell(w.Uncommon)
			confidence := w.Confidence
			if truncated {
				confidence = "low"
			}
			t.Rows = append(t.Rows, researchRow{Cells: []string{
				researchTimeCell(w.Start), researchTimeCell(w.End), strconv.Itoa(w.ActiveHours), strconv.Itoa(w.PeakSources),
				strconv.Itoa(w.CurrentSources), strconv.Itoa(w.CurrentEvents), strconv.Itoa(w.BadUsers), strconv.Itoa(w.BadPass), strconv.Itoa(w.BadKeys),
				uncommon, strconv.Itoa(w.PriorSources), strconv.Itoa(w.PriorEvents), w.Change, confidence, w.Basis,
			}})
		}
		if len(t.Rows) == 0 {
			note += " No " + strings.ToLower(strings.TrimSuffix(title, " waves")) + " wave met the review thresholds."
		}
		return t
	}
	writeResearch(w, researchResponse{Note: note, Tables: []researchTable{
		windows,
		tableFor("journal", "Journal failed-auth waves"),
		tableFor("cowrie", "Cowrie decoy failed-auth waves"),
	}})
}
