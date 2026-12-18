package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/intel/abuseipdb"
	"github.com/networkshard/shardlure/internal/store"
)

type intelResponse struct {
	GeneratedAt    string               `json:"generatedAt"`
	StartedAt      string               `json:"startedAt"`     // RFC3339 process start time
	UptimeSeconds  int64                `json:"uptimeSeconds"` // seconds the live process has been running
	Summary        summaryBlock         `json:"summary"`
	TopCountries   []topCountryRow      `json:"topCountries"` // true attack geography (all events by country)
	Radar          []radarRow           `json:"radar"`        // top actors by attempts/hour (brute-force radar)
	KindCounts     []labelCountRow      `json:"kindCounts"`
	IntentCounts   []labelCountRow      `json:"intentCounts"`
	PlaybookCounts []labelCountRow      `json:"playbookCounts"`
	SourceCounts   []labelCountRow      `json:"sourceCounts"`
	Heatmap        []heatmapCell        `json:"heatmap"`
	Actors         []intelActorRow      `json:"actors"`
	RecentCommands []commandRow         `json:"recentCommands"`
	SensorActivity *sensorActivityBlock `json:"sensor_activity,omitempty"`
}

type labelCountRow struct {
	Label string `json:"label"`
	Hits  int    `json:"hits"`
}

// radarRow is one bar in the Brute-Force Radar: an attacker IP and its
// attempts-per-hour rate.
type radarRow struct {
	IP       string  `json:"ip"`
	RateHour float64 `json:"rateHour"`
}

type heatmapCell struct {
	T    int64  `json:"t"`
	Kind string `json:"kind"`
	N    int    `json:"n"`
}

type intelActorRow struct {
	DerivedCurrent bool         `json:"derivedCurrent"`
	GeneratedNotes string       `json:"generatedNotes"`
	ID             string       `json:"id"`
	IP             string       `json:"ip"`
	Source         string       `json:"source"`
	Playbook       string       `json:"playbook"`
	Intent         string       `json:"intent"`
	Events         int          `json:"events"`
	UniqueUsers    int          `json:"uniqueUsers"`
	RateHour       float64      `json:"rateHour"`
	ProbeScore     int          `json:"probeScore"`
	Confidence     int          `json:"confidence"`
	HASSH          string       `json:"hassh,omitempty"`
	SSHClient      string       `json:"sshClient,omitempty"`
	FirstSeen      string       `json:"firstSeen"`
	LastSeen       string       `json:"lastSeen"`
	Country        string       `json:"country,omitempty"`
	City           string       `json:"city,omitempty"`
	CC             string       `json:"cc,omitempty"`
	TopUsers       []topUserRow `json:"topUsers"`
	LastCommand    string       `json:"lastCommand,omitempty"`
}

type commandRow struct {
	TS       string `json:"ts"`
	Kind     string `json:"kind"`
	IP       string `json:"ip"`
	User     string `json:"user"`
	Actor    string `json:"actor"`
	Command  string `json:"command"`
	NonText  bool   `json:"nonText,omitempty"`
	Session  string `json:"session,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Filename string `json:"filename,omitempty"`
	Source   string `json:"source"`
}

type actorDetailResponse struct {
	Actor    intelActorRow `json:"actor"`
	Commands []commandRow  `json:"commands"`
	Events   []commandRow  `json:"events"`
	// ReportEligible is true only when AbuseIPDB reporting is armed
	// (report_enabled + key present) AND this actor passes the same Vet gate
	// the report path enforces. The dashboard shows the "Report" button only
	// when true, so a mis-click can't file a report the backend would reject.
	ReportEligible bool `json:"reportEligible"`
	// Campaigns is the actor's campaign badge; omitted when it has none or
	// the lookup failed (a badge never fails the actor view).
	Campaigns []actorCampaignJSON `json:"campaigns,omitempty"`
}

type actorCampaignJSON struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	SuggestedName string `json:"suggestedName"`
}

func (s *Server) handleIntelPage(w http.ResponseWriter, r *http.Request) {
	// The browser uses the HttpOnly sign-in cookie for both HTML and API calls.
	if !s.requirePageAuth(w, r) {
		return
	}
	if !s.applicationAvailable(w, r) {
		return
	}
	s.writeDashboardHTML(w, intelHTML)
}

func (s *Server) handleIntel(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	// Whole-table aggregates come from the shared TTL cache: this endpoint
	// is polled every 5s per open tab and each of these was a full-table
	// scan/aggregation.
	stats, err := s.summaryStatsCached()
	if err != nil {
		httpError(w, "intel", err, http.StatusInternalServerError)
		return
	}

	now := time.Now()
	resp := intelResponse{
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		StartedAt:     s.startedAt.UTC().Format(time.RFC3339),
		UptimeSeconds: int64(now.Sub(s.startedAt).Seconds()),
		Summary: summaryBlock{
			EventCount: stats.Events,
			ActorCount: stats.Actors,
			UniqueIPs:  stats.UniqueIPs,
			Countries:  stats.Countries,
		},
	}
	// Attack Geography: true hits-by-country over ALL events (was recomputed
	// client-side over only the recent-N actor slice, so a dominant high-volume
	// IP outside that slice — e.g. 64k hits from Brazil — vanished from the
	// chart). Authoritative SQL aggregation joined to the geo cache, cached and
	// shared with /api/dashboard so it isn't run twice per page load.
	resp.SensorActivity = s.sensorActivityCached(true)
	resp.TopCountries = append(resp.TopCountries, s.topCountriesCached()...)
	// Brute-Force Radar: the most aggressive actors across ALL actors (was derived
	// client-side from the recent-80 actor slice, so it showed ~171/h when the
	// true peak was 3000+/h).
	//
	// Ranked and displayed by the WINDOWED rate. It used to order by the stored
	// attempts_per_hour, which is a lifetime average, so a widget captioned
	// "most aggressive" put an actor mid-escalation below one that was briefly
	// loud a month ago, and printed a figure 2-3x below the real current rate.
	//
	// Derived from the cached per-actor counts (recentCountsCached): ranking is
	// in memory and only the top 8 are read, by primary key.
	if rc := s.recentCountsCached(); rc != nil {
		top := s.st.TopActorRatesFromCounts
		if s.topActorRates != nil {
			top = s.topActorRates
		}
		// A store error drops only the radar: the rest of the page renders.
		// It is logged once per radarErrLogEvery, not on every 5 s poll.
		if rad, err := top(rc.counts, rc.hours, 8); err != nil {
			s.radarErrLog.log("intel_radar", err)
		} else {
			for _, r := range rad {
				resp.Radar = append(resp.Radar, radarRow{
					IP:       r.Actor.PrimaryIP,
					RateHour: r.PerHour,
				})
			}
		}
	}

	for _, k := range stats.KindCounts {
		resp.KindCounts = append(resp.KindCounts, labelCountRow{Label: k.Label, Hits: k.Hits})
	}

	for _, k := range stats.IntentCounts {
		resp.IntentCounts = append(resp.IntentCounts, labelCountRow{Label: k.Label, Hits: k.Hits})
	}

	for _, k := range stats.PlaybookCounts {
		resp.PlaybookCounts = append(resp.PlaybookCounts, labelCountRow{Label: k.Label, Hits: k.Hits})
	}

	for _, k := range stats.SourceCounts {
		resp.SourceCounts = append(resp.SourceCounts, labelCountRow{Label: k.Label, Hits: k.Hits})
	}

	for _, c := range stats.HourlyByKind {
		resp.Heatmap = append(resp.Heatmap, heatmapCell{
			T:    c.Hour.Unix(),
			Kind: c.Kind,
			N:    c.Hits,
		})
	}

	actors, err := s.st.ListActors(80)
	if err != nil {
		httpError(w, "intel", err, http.StatusInternalServerError)
		return
	}
	geoIPs := make([]string, 0, len(actors))
	actorIDs := make([]string, 0, len(actors))
	for _, a := range actors {
		geoIPs = append(geoIPs, a.PrimaryIP)
		actorIDs = append(actorIDs, a.ID)
	}
	// Fire-and-forget: both frontends render "resolving…" for missing geo,
	// so blocking this 5s-polled handler on outbound lookups (up to the
	// whole poll interval during an attack wave) buys nothing. prefetch
	// dedupes in-flight lookups, so overlapping polls are safe.
	go s.geo.prefetch(geoIPs, 5*time.Second)

	// Windowed attack rates for the whole listed set, from the shared 10s cache:
	// one indexed GROUP BY, not one per actor.
	rates := s.recentRatesCached()

	// Top users per actor from a 60 s per-actor SWR cache (actorUsersTTL): the
	// batched window query sorts every username of the listed actors, which
	// was ~92% of this handler's CPU on the production copy.
	usersByActor, err := s.actorUsersCached(actorIDs)
	if err != nil {
		httpError(w, "intel", err, http.StatusInternalServerError)
		return
	}
	// Last command per actor in one batched query so the actor table's
	// "Last cmd" column is populated (it was permanently blank — handleIntel
	// never set LastCommand, only the detail endpoint did). Best-effort: on
	// error leave the column empty rather than failing the whole panel, but
	// log it (rate-limited like the radar). Since v26 the read names its
	// indexes via INDEXED BY, so a dropped index fails it on every poll until
	// the next Open heals it; a silent blank column hid that.
	lastCmdByActor, err := s.st.LastCommandsForActors(actorIDs)
	if err != nil {
		s.lastCmdErrLog.log("intel_last_command", err)
		lastCmdByActor = nil
	}

	for _, a := range actors {
		row := intelActorRow{
			DerivedCurrent: a.DerivedCurrent,
			GeneratedNotes: a.GeneratedNotes,
			ID:             a.ID,
			IP:             a.PrimaryIP,
			Source:         string(a.Source),
			Playbook:       a.Playbook,
			Intent:         a.Intent,
			Events:         a.EventCount,
			UniqueUsers:    a.UniqueUsers,
			// Windowed, not the stored lifetime average: the UI renders this as
			// "rate/h" meaning current intensity, and a lifetime mean understates
			// an escalating attacker 2-3x. Absent from the map = no recent
			// activity, which displays honestly as 0.
			RateHour:   rates[a.ID],
			ProbeScore: a.ProbeScore,
			Confidence: a.Confidence,
			HASSH:      a.HASSH,
			SSHClient:  a.SSHClient,
			FirstSeen:  a.FirstSeen.UTC().Format(time.RFC3339),
			LastSeen:   a.LastSeen.UTC().Format(time.RFC3339),
		}
		if !isPrivateIP(a.PrimaryIP) {
			g := s.geo.cached(a.PrimaryIP)
			if g.OK {
				row.Country = g.Country
				row.City = g.City
				row.CC = g.CC
			}
		}
		for _, u := range usersByActor[a.ID] {
			row.TopUsers = append(row.TopUsers, topUserRow{User: u.Username, Hits: u.Count})
		}
		row.LastCommand, _ = summaryCommandText(lastCmdByActor[a.ID])
		resp.Actors = append(resp.Actors, row)
	}

	cmds, err := s.st.RecentCommands(120)
	if err != nil {
		httpError(w, "intel", err, http.StatusInternalServerError)
		return
	}
	for _, c := range cmds {
		resp.RecentCommands = append(resp.RecentCommands, recentCommandRow(c))
	}

	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleActorDetail(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	a, err := s.st.GetActor(id)
	if err != nil {
		httpError(w, "intel", err, http.StatusNotFound)
		return
	}

	row := intelActorRow{
		DerivedCurrent: a.DerivedCurrent,
		GeneratedNotes: a.GeneratedNotes,
		ID:             a.ID,
		IP:             a.PrimaryIP,
		Source:         string(a.Source),
		Playbook:       a.Playbook,
		Intent:         a.Intent,
		Events:         a.EventCount,
		UniqueUsers:    a.UniqueUsers,
		RateHour:       s.recentRatesCached()[a.ID],
		ProbeScore:     a.ProbeScore,
		Confidence:     a.Confidence,
		HASSH:          a.HASSH,
		SSHClient:      a.SSHClient,
		FirstSeen:      a.FirstSeen.UTC().Format(time.RFC3339),
		LastSeen:       a.LastSeen.UTC().Format(time.RFC3339),
	}
	if !isPrivateIP(a.PrimaryIP) {
		g := s.geo.cached(a.PrimaryIP)
		if g.OK {
			row.Country = g.Country
			row.City = g.City
			row.CC = g.CC
		}
	}
	users, err := s.st.ActorUsersLimit(id, 20)
	if err != nil {
		httpError(w, "intel", err, http.StatusInternalServerError)
		return
	}
	for _, u := range users {
		row.TopUsers = append(row.TopUsers, topUserRow{User: u.Username, Hits: u.Count})
	}
	if cmd, err := s.st.LastCommandByActor(id); err == nil {
		row.LastCommand = cmd
	} else if !errors.Is(err, sql.ErrNoRows) {
		httpError(w, "intel", err, http.StatusInternalServerError)
		return
	}

	events, err := s.st.EventsByActor(id, 150)
	if err != nil {
		httpError(w, "intel", err, http.StatusInternalServerError)
		return
	}
	var cmds []commandRow
	var all []commandRow
	for _, e := range events {
		cr := commandRowFromEvent(e)
		all = append(all, cr)
		if e.Command != "" {
			cmds = append(cmds, cr)
		}
	}
	sort.Slice(cmds, func(i, j int) bool { return cmds[i].TS > cmds[j].TS })

	// Compute AbuseIPDB report eligibility with the SAME Vet gate the report
	// endpoint enforces, so the button only shows when a report would succeed.
	reportEligible := false
	if s.abuseEnabledLive() && s.abuseKeyLive() != "" {
		cand, evidenceErr := s.reportCandidateForIPCached(r.Context(), a.PrimaryIP)
		ok, _ := abuseipdb.Vet(cand,
			s.abuseAdmin, s.abuseMinProbeLive(), time.Now())
		if evidenceErr == nil && ok {
			// Also hide the button if we already reported within the window,
			// so the operator isn't offered a no-op.
			if already, _ := s.st.AbuseIPDBReported(a.PrimaryIP, s.abuseRewindowLive()); !already {
				reportEligible = true
			}
		}
	}

	var camps []actorCampaignJSON
	if cs, err := s.st.CampaignsForActor(r.Context(), a.ID); err == nil {
		for _, c := range cs {
			camps = append(camps, actorCampaignJSON{ID: c.ID, Name: c.Name, SuggestedName: c.SuggestedName})
		}
	}

	_ = json.NewEncoder(w).Encode(actorDetailResponse{
		Actor:          row,
		Commands:       cmds,
		Events:         all,
		ReportEligible: reportEligible,
		Campaigns:      camps,
	})
}

// The dashboard summary is not the evidence view. Keep the original input
// in actor/session details; don't pass binary-looking text to the table or
// command palette. Printable Unicode and multiline commands remain readable.
func recentCommandRow(e store.CommandEvent) commandRow {
	row := commandRowFromEvent(e)
	row.Command, row.NonText = summaryCommandText(row.Command)
	return row
}

func summaryCommandText(cmd string) (string, bool) {
	for _, r := range cmd {
		if r == unicode.ReplacementChar || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return "Non-text shell input", true
		}
	}
	return cmd, false
}

func commandRowFromEvent(e store.CommandEvent) commandRow {
	return commandRow{
		TS:       e.TS.UTC().Format(time.RFC3339),
		Kind:     string(e.Kind),
		IP:       e.SrcIP,
		User:     e.Username,
		Actor:    actor.TrimActorPrefix(e.ActorID),
		Command:  e.Command,
		Session:  e.SessionID,
		SHA256:   e.SHA256,
		Filename: e.Filename,
		Source:   string(e.Source),
	}
}
