package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"hash/fnv"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/intel/abuseipdb"
	"github.com/networkshard/shardlure/internal/intel/bazaar"
	"github.com/networkshard/shardlure/internal/intel/deobf"
	"github.com/networkshard/shardlure/internal/intel/enrich"
	"github.com/networkshard/shardlure/internal/intel/graph"
	"github.com/networkshard/shardlure/internal/intel/ioc"
	"github.com/networkshard/shardlure/internal/intel/mitre"
	"github.com/networkshard/shardlure/internal/intel/payload"
	"github.com/networkshard/shardlure/internal/intel/replay"
	"github.com/networkshard/shardlure/internal/intel/ttp"
	"github.com/networkshard/shardlure/internal/intel/wordlist"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

var (
	classifyMu    sync.Mutex
	classifyCache = make(map[string]bazaar.Classification, 256)
)

// ==== /api/intel/mitre ============================================

type mitreResponse struct {
	GeneratedAt string `json:"generatedAt"`
	WindowHours int    `json:"windowHours"`
	// Present only when the windowed analysis was capped; see windowSample.
	Sampled     *windowSample      `json:"sampled,omitempty"`
	TotalEvents int                `json:"totalEvents"`
	Hits        []mitreHit         `json:"hits"`
	Grid        []mitre.GridTactic `json:"grid"`
}

type mitreHit struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Tactic     string          `json:"tactic"`
	URL        string          `json:"url,omitempty"`
	Count      int             `json:"count"`
	ActorCount int             `json:"actorCount"`
	TopActors  []mitreTopActor `json:"topActors,omitempty"`
}

type mitreTopActor struct {
	ID    string `json:"id"` // stripped of "journal:" / "cowrie:"
	Count int    `json:"count"`
}

// handleIntelMitre runs the MITRE classifier over the requested time
// window and returns both the ranked hit list (for the "techniques
// observed" panel) and the full coverage grid (for the heat-grid
// widget). The grid intentionally includes every catalogued technique
// with count=0 for techniques we haven't observed — that empty pattern
// is the value of a coverage view.
func (s *Server) handleIntelMitre(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 24)
	// Bounded to the most-recent defaultWindowEventCap events; total is the true
	// window population so TotalEvents stays honest and the header discloses any
	// truncation (see discloseWindowTruncation) rather than silently classifying
	// a fraction — the failure mode of the old fixed 20000-event cap.
	events, total, err := s.eventsForWindowCached(windowHours)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	discloseWindowTruncation(w, len(events), total)

	hits := mitre.Classify(events)
	resp := mitreResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		// Disclosed in the BODY as well as the header: no panel reads response
		// headers, so a capped analysis rendered as if it covered the window.
		Sampled:     sampledWindow(len(events), total),
		TotalEvents: total, // true window total, even when the analysis was capped
		Grid:        mitre.CoverageGrid(hits),
	}
	for _, h := range hits {
		mh := mitreHit{
			ID:         h.Technique.ID,
			Name:       h.Technique.Name,
			Tactic:     string(h.Technique.Tactic),
			URL:        h.Technique.URL,
			Count:      h.Count,
			ActorCount: len(h.ActorCounts),
		}
		// Top 5 actors per technique, sorted by count desc then id
		// asc so refreshes don't flip the order on ties.
		actors := make([]mitreTopActor, 0, len(h.ActorCounts))
		for id, c := range h.ActorCounts {
			actors = append(actors, mitreTopActor{ID: actor.TrimActorPrefix(id), Count: c})
		}
		sort.Slice(actors, func(i, j int) bool {
			if actors[i].Count != actors[j].Count {
				return actors[i].Count > actors[j].Count
			}
			return actors[i].ID < actors[j].ID
		})
		if len(actors) > 5 {
			actors = actors[:5]
		}
		mh.TopActors = actors
		resp.Hits = append(resp.Hits, mh)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// ==== /api/intel/sessions and /api/intel/session =================

type sessionsResponse struct {
	GeneratedAt string       `json:"generatedAt"`
	WindowHours int          `json:"windowHours"`
	Total       int          `json:"total"`    // true distinct sessions in window
	Returned    int          `json:"returned"` // rows actually sent (newest N)
	Sessions    []sessionRow `json:"sessions"`
}

type sessionRow struct {
	ID        string `json:"id"`
	IP        string `json:"ip"`
	User      string `json:"user,omitempty"`
	HASSH     string `json:"hassh,omitempty"`
	Client    string `json:"client,omitempty"`
	Actor     string `json:"actor,omitempty"`
	Start     string `json:"start"`
	End       string `json:"end"`
	DurMillis int64  `json:"durMs"`
	// DurExact is true when durMs came from cowrie's session.closed duration_ms
	// rather than the MAX(ts)-MIN(ts) fallback, so the UI can mark it precise.
	DurExact bool   `json:"durExact,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Events   int    `json:"events"`
	Commands int    `json:"commands"`
}

func (s *Server) handleIntelSessions(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 24)
	since := time.Now().Add(-time.Duration(windowHours) * time.Hour)
	// Default 200; clients can request up to 2000. Values above the
	// ceiling clamp rather than silently fall back so paginators see
	// a predictable maximum.
	limit := 200
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 {
		if n > 2000 {
			n = 2000
		}
		limit = n
	}
	// minCommands filters to sessions that actually ran commands, server-side.
	// The replay generator needs this: it can only build a script from a session
	// with commands, and on live data ~99.5% of sessions are bare connects. The
	// dropdown used to filter client-side AFTER this handler's LIMIT, so it saw 8
	// replayable sessions out of 1,876 and mislabelled the shortfall as "none in
	// window". Clamped to a sane ceiling; anything else is treated as unset.
	var opts []store.SessionListOptions
	if n, err := strconv.Atoi(r.URL.Query().Get("minCommands")); err == nil && n > 0 {
		if n > 1000 {
			n = 1000
		}
		opts = append(opts, store.SessionListOptions{MinCommands: n})
	}
	// One aggregation pass returns the page and the true total for the same
	// opts, so the total describes the same population as the rows (a count of
	// all sessions beside a command-filtered page would read as truncation).
	sessions, total, err := s.st.ListSessionsWithTotal(since, limit, opts...)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	resp := sessionsResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		Total:       total,
		Returned:    len(sessions),
	}
	for _, sm := range sessions {
		// Prefer cowrie's authoritative duration_ms (session.closed); it counts
		// the idle tail before disconnect that MAX(ts)-MIN(ts) can't see. Fall
		// back to the ts-delta when the closed event wasn't captured.
		dur := sm.EndTS.Sub(sm.StartTS).Milliseconds()
		if dur < 0 {
			dur = 0
		}
		exact := false
		if sm.DurationMs > 0 {
			dur = sm.DurationMs
			exact = true
		}
		resp.Sessions = append(resp.Sessions, sessionRow{
			ID:        sm.ID,
			IP:        sm.SrcIP,
			User:      sm.Username,
			HASSH:     sm.HASSH,
			Client:    sm.SSHClient,
			Actor:     actor.TrimActorPrefix(sm.ActorID),
			Start:     sm.StartTS.UTC().Format(time.RFC3339),
			End:       sm.EndTS.UTC().Format(time.RFC3339),
			DurMillis: dur,
			DurExact:  exact,
			Arch:      sm.Arch,
			Events:    sm.EventCount,
			Commands:  sm.CmdCount,
		})
	}
	_ = json.NewEncoder(w).Encode(resp)
}

type sessionDetailResponse struct {
	ID                      string             `json:"id"`
	IP                      string             `json:"ip"`
	User                    string             `json:"user,omitempty"`
	Arch                    string             `json:"arch,omitempty"`
	DurMillis               int64              `json:"durMs,omitempty"`
	DurExact                bool               `json:"durExact,omitempty"`
	Start                   string             `json:"start"`
	End                     string             `json:"end"`
	Lines                   []sessionEventRow  `json:"lines"`
	Transcript              *sessionTranscript `json:"transcript,omitempty"`
	FileActivityUnavailable bool               `json:"fileActivityUnavailable,omitempty"`
}

// sessionTranscript is the decoded cowrie ttylog for the session, if
// one was captured. Bytes is the raw artifact size on disk; Text is the
// human-readable transcript (ANSI-stripped). Truncated reports whether
// Text was clipped to keep the JSON payload small.
type sessionTranscript struct {
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

type sessionEventRow struct {
	Activity        string `json:"activity,omitempty"`
	SFTPCloseReason string `json:"sftpCloseReason,omitempty"`
	TS              string `json:"ts"`
	OffsetMs        int64  `json:"offsetMs"`
	Kind            string `json:"kind"`
	User            string `json:"user,omitempty"`
	Command         string `json:"command,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Filename        string `json:"filename,omitempty"`
	// Dst is the proxy/pivot destination (host:port) on tunnel lines, so the
	// timeline shows where the attacker forwarded to. Empty on other kinds.
	Dst   string   `json:"dst,omitempty"`
	Techs []string `json:"techs,omitempty"`
}

func (s *Server) handleIntelSession(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	events, err := s.st.SessionEvents(id)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	if len(events) == 0 {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}

	// Pick the most recent non-empty username. The previous code
	// pulled events[len-1].Username, which is almost always a
	// `command` event with Username="" - cowrie only stamps the user
	// on the login/auth events at the start of the session. Walk
	// from newest to oldest so re-auth events (e.g. su) take
	// precedence over the initial login.
	var user string
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Username != "" {
			user = events[i].Username
			break
		}
	}
	resp := sessionDetailResponse{
		ID:    id,
		IP:    events[0].SrcIP,
		User:  user,
		Start: events[0].TS.UTC().Format(time.RFC3339),
		End:   events[len(events)-1].TS.UTC().Format(time.RFC3339),
	}
	// Header enrichment from the cowrie side-channel: real duration_ms + arch.
	if meta, err := s.st.SessionMetaForSessions([]string{id}); err == nil {
		if m, ok := meta[id]; ok {
			resp.Arch = m.Arch
			if m.DurationMs > 0 {
				resp.DurMillis = m.DurationMs
				resp.DurExact = true
			}
		}
	}
	if resp.DurMillis == 0 {
		if d := events[len(events)-1].TS.Sub(events[0].TS).Milliseconds(); d > 0 {
			resp.DurMillis = d
		}
	}
	files, unavailable := s.fileObservationsForView(r.Context(), events)
	resp.FileActivityUnavailable = unavailable
	t0 := events[0].TS
	for _, e := range events {
		row := sessionEventRow{
			Activity:        files[e.ID].Activity,
			SFTPCloseReason: files[e.ID].SFTPCloseReason,
			TS:              e.TS.UTC().Format(time.RFC3339),
			OffsetMs:        e.TS.Sub(t0).Milliseconds(),
			Kind:            string(e.Kind),
			User:            e.Username,
			Command:         e.Command,
			SHA256:          e.SHA256,
			Filename:        e.Filename,
			Techs:           mitre.ClassifyOne(e),
		}
		if e.Kind == models.KindTunnel && e.DstIP != "" {
			row.Dst = e.DstIP
			if e.DstPort > 0 {
				row.Dst = net.JoinHostPort(e.DstIP, strconv.Itoa(e.DstPort))
			}
		}
		resp.Lines = append(resp.Lines, row)
	}

	// Attach the decoded TTY transcript if cowrie captured one for
	// this session. We cap the inline payload at 256 KiB so a huge
	// transcript can't bloat the JSON response -- the raw file is
	// still on disk for anyone who wants the full session replay.
	if art, err := s.st.CowrieTTYArtifactForSession(id); err == nil && art != nil && art.LocalPath != "" {
		const maxInline = 256 * 1024
		if data, err := os.ReadFile(art.LocalPath + ".txt"); err == nil && len(data) > 0 {
			text := string(data)
			truncated := false
			if len(text) > maxInline {
				text = text[:maxInline]
				truncated = true
			}
			resp.Transcript = &sessionTranscript{
				SHA256:    art.SHA256,
				Bytes:     art.SizeBytes,
				Text:      text,
				Truncated: truncated,
			}
		}
	}

	_ = json.NewEncoder(w).Encode(resp)
}

// windowHoursFromQuery accepts UI chip values (1h/24h/7d/30d) or a
// bare integer hours value. Defaults to fallback on parse failure so
// the endpoint never 400s on a stray query string.
func windowHoursFromQuery(v string, fallback int) int {
	v = strings.TrimSpace(strings.ToLower(v))
	switch v {
	case "", "0":
		return fallback
	case "1h":
		return 1
	case "24h":
		return 24
	case "7d":
		return 24 * 7
	case "30d":
		return 24 * 30
	}
	if strings.HasSuffix(v, "h") {
		if n, err := strconv.Atoi(strings.TrimSuffix(v, "h")); err == nil && n > 0 {
			return n
		}
	}
	if strings.HasSuffix(v, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(v, "d")); err == nil && n > 0 {
			return n * 24
		}
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n
	}
	return fallback
}

// ==== /api/intel/ttp ==============================================

type ttpResponse struct {
	GeneratedAt string `json:"generatedAt"`
	WindowHours int    `json:"windowHours"`
	// Present only when the windowed analysis was capped; see windowSample.
	Sampled *windowSample `json:"sampled,omitempty"`
	Total   int           `json:"total"`
	Rows    []ttp.Row     `json:"rows"`
}

func (s *Server) handleIntelTTP(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 168) // default 7d for TTP
	since := time.Now().Add(-time.Duration(windowHours) * time.Hour)
	events, evTotal, err := s.st.CommandWindow(r.Context(), since, 0)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	discloseWindowTruncation(w, len(events), evTotal)
	limit := 100
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 1000 {
		limit = n
	}
	rows := ttp.Harvest(events, 0)
	total := len(rows)
	if len(rows) > limit {
		rows = rows[:limit]
	}
	_ = json.NewEncoder(w).Encode(ttpResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		Sampled:     sampledWindow(len(events), evTotal),
		Total:       total,
		Rows:        rows,
	})
}

// ==== /api/intel/tunnels ==========================================

type tunnelsResponse struct {
	GeneratedAt string `json:"generatedAt"`
	WindowHours int    `json:"windowHours"`
	// Total is the distinct-destination count for the whole window; Returned is
	// how many of them this page carries. They differ once the LIMIT bites, and
	// the widget says "top N of M" when it does.
	Total    int                  `json:"total"`
	Returned int                  `json:"returned"`
	Targets  []store.TunnelTarget `json:"targets"`
}

// handleIntelTunnels serves the proxy/pivot destinations attackers forwarded
// to through the honeypot (cowrie direct-tcpip). Queries the store's grouped
// aggregate directly rather than the windowed event cache — this is a small
// GROUP BY, and the cache is tuned for the classifier's full-event consumers.
func (s *Server) handleIntelTunnels(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 168) // 7d default
	since := time.Now().Add(-time.Duration(windowHours) * time.Hour)
	limit := 50
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 1000 {
		limit = n
	}
	targets, err := s.st.TopTunnelTargets(since, limit)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	// Total = true distinct-destination count for the window (not len(targets),
	// which is the LIMIT-capped page size). Same disclosure discipline as
	// handleIntelPayloads; fall back to the page size rather than failing the
	// panel, since an under-reported total still renders useful rows.
	total, err := s.st.CountTunnelTargetsSince(since)
	if err != nil {
		total = len(targets)
	}
	_ = json.NewEncoder(w).Encode(tunnelsResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		Total:       total,
		Returned:    len(targets),
		Targets:     targets,
	})
}

// ==== /api/intel/deobf ============================================

type deobfRow struct {
	TS       string        `json:"ts"`
	SrcIP    string        `json:"srcIp,omitempty"`
	Session  string        `json:"session,omitempty"`
	Actor    string        `json:"actor,omitempty"`
	Original string        `json:"original"`
	Final    string        `json:"final"`
	Layers   []deobf.Layer `json:"layers"`
}

type deobfResponse struct {
	GeneratedAt string `json:"generatedAt"`
	WindowHours int    `json:"windowHours"`
	// Present only when the windowed analysis was capped; see windowSample.
	Sampled *windowSample `json:"sampled,omitempty"`
	Scanned int           `json:"scanned"`
	Matched int           `json:"matched"`
	Rows    []deobfRow    `json:"rows"`
}

func (s *Server) handleIntelDeobf(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}

	// Ad-hoc one-shot mode: POST/GET ?cmd=… decodes a single input.
	if cmd := r.URL.Query().Get("cmd"); cmd != "" {
		res := deobf.Decode(cmd)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(res)
		return
	}

	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 168) // 7d default
	events, total, err := s.eventsForWindowCached(windowHours)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	discloseWindowTruncation(w, len(events), total)

	resp := deobfResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		Sampled:     sampledWindow(len(events), total),
		// Non-nil so a zero-match window serialises "rows":[] rather than
		// "rows":null. The dashboard guards it, but any other consumer would
		// have to as well — same API hygiene as the MITRE technique lists.
		Rows: []deobfRow{},
	}
	limit := 200
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 2000 {
		limit = n
	}

	for _, e := range events {
		if e == nil || e.Kind != models.KindCommand {
			continue
		}
		cmd := strings.TrimSpace(e.Command)
		if cmd == "" {
			continue
		}
		resp.Scanned++
		res := deobf.Decode(cmd)
		if len(res.Layers) == 0 {
			continue
		}
		resp.Matched++
		if len(resp.Rows) < limit {
			resp.Rows = append(resp.Rows, deobfRow{
				TS:       e.TS.UTC().Format(time.RFC3339),
				SrcIP:    e.SrcIP,
				Session:  e.SessionID,
				Actor:    actor.TrimActorPrefix(e.ActorID),
				Original: res.Original,
				Final:    res.Final,
				Layers:   res.Layers,
			})
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}

// ==== /api/intel/replay ===========================================

func (s *Server) handleIntelReplay(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	sid := strings.TrimSpace(r.URL.Query().Get("session"))
	if sid == "" {
		http.Error(w, "missing session id", http.StatusBadRequest)
		return
	}
	events, err := s.st.SessionEvents(sid)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	// An unknown session is a 404, matching /api/intel/session. It used to render
	// a script anyway: a typo'd or purged id produced a 200 and a download named
	// after a session that does not exist, containing nothing. A session that
	// really has no commands still renders - that is a true empty replay, and the
	// header says which session it is for.
	if len(events) == 0 {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	opts := replay.Options{
		IncludeSleeps: r.URL.Query().Get("sleeps") != "0",
		DryRun:        r.URL.Query().Get("dryrun") == "1",
	}
	script := replay.Render(sid, events, opts)

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "download" {
		// Sanitise session id for filename use.
		safe := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '_'
		}, sid)
		fname := "shardlure-replay-" + safe + ".sh"
		w.Header().Set("Content-Type", "application/x-sh; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
		_, _ = w.Write([]byte(script))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		Session string `json:"session"`
		Script  string `json:"script"`
	}{Session: sid, Script: script})
}

// ==== /api/intel/graph ============================================

func (s *Server) handleIntelGraph(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 168) // 7d default
	topN := 60
	if n, err := strconv.Atoi(r.URL.Query().Get("top")); err == nil && n > 0 && n <= 500 {
		topN = n
	}
	events, total, err := s.eventsForWindowCached(windowHours)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	discloseWindowTruncation(w, len(events), total)
	g := graph.Build(events, topN) // Nodes and Edges are never nil (see Build): an empty window encodes as [].
	// Sum the per-kind distinct totals so the UI can show "rendered of total".
	totalNodes := 0
	for _, n := range g.Totals {
		totalNodes += n
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		GeneratedAt string                 `json:"generatedAt"`
		WindowHours int                    `json:"windowHours"`
		Sampled     *windowSample          `json:"sampled,omitempty"`
		Nodes       []graph.Node           `json:"nodes"`
		Edges       []graph.Edge           `json:"edges"`
		Totals      map[graph.NodeKind]int `json:"totals"`     // true distinct per kind, pre-cap
		TotalNodes  int                    `json:"totalNodes"` // sum of all distinct nodes pre-cap
		Cap         int                    `json:"cap"`        // top-N per kind applied
	}{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		// Node-capping ("N of M nodes") was already disclosed, which made the
		// panel LOOK fully transparent while the event window underneath it was
		// silently sampled — two different truncations, only one admitted.
		Sampled:    sampledWindow(len(events), total),
		Nodes:      g.Nodes,
		Edges:      g.Edges,
		Totals:     g.Totals,
		TotalNodes: totalNodes,
		Cap:        g.Cap,
	})
}

// ==== /api/intel/wordlist =========================================

type wordlistResponse struct {
	GeneratedAt string           `json:"generatedAt"`
	WindowHours int              `json:"windowHours"`
	Kind        string           `json:"kind"`
	Total       int              `json:"total"`
	Entries     []wordlist.Entry `json:"entries"`
}

func (s *Server) handleIntelWordlist(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cred := s.dashboardCredential()
	if cred.token == "" {
		http.Error(w, "credential wordlists require a dashboard token; set one in Settings", http.StatusForbidden)
		return
	}
	if !s.requireDashboardToken(w, r, cred) {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	if kind == "" {
		kind = "users"
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}

	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 720) // 30d default
	since := time.Now().Add(-time.Duration(windowHours) * time.Hour)
	switch format {
	case "quality":
		quality, err := s.st.CredentialQualitySince(since)
		if err != nil {
			httpError(w, "credential quality", err, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(quality)
		return
	case "json", "txt":
	default:
		http.Error(w, "invalid format (json|txt|quality)", http.StatusBadRequest)
		return
	}

	// Counted in SQL, NOT by folding the window's events in memory. That fetch is
	// capped at defaultWindowEventCap, so on a busy deployment this panel used to
	// describe a sample while presenting itself as the window total: measured at
	// 200k of 533,647 events, every count ~60% low and 47% of distinct usernames
	// missing entirely. Coverage is the whole point of a wordlist.
	var (
		counts []store.CredentialCount
		err    error
	)
	switch kind {
	case "users", "usernames":
		counts, err = s.st.TopUsernamesSince(since, 0)
	case "passwords":
		counts, err = s.st.TopPasswordsSince(since, 0)
	case "combos":
		counts, err = s.st.TopCombosSince(since, 0)
	default:
		http.Error(w, "invalid kind (users|passwords|combos)", http.StatusBadRequest)
		return
	}
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	entries := make([]wordlist.Entry, 0, len(counts))
	for _, c := range counts {
		entries = append(entries, wordlist.Entry{
			Username: c.Username, Password: c.Password, Count: c.Count,
		})
	}

	// Optional limit for JSON preview; TXT downloads always send the
	// full list since that's the whole point.
	if format == "json" {
		limit := 100
		if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 50000 {
			limit = n
		}
		total := len(entries)
		if len(entries) > limit {
			entries = entries[:limit]
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(wordlistResponse{
			GeneratedAt: time.Now().UTC().Format(time.RFC3339),
			WindowHours: windowHours,
			Kind:        kind,
			Total:       total,
			Entries:     entries,
		})
		return
	}

	// Legacy line format. The quality response reports ambiguous pairs.
	var fname string
	switch kind {
	case "users", "usernames":
		fname = "shardlure-users-"
	case "passwords":
		fname = "shardlure-passwords-"
	case "combos":
		fname = "shardlure-combos-"
	}
	fname += time.Now().UTC().Format("20060102T150405Z") + ".txt"

	var sb strings.Builder
	switch kind {
	case "users", "usernames":
		wordlist.WriteLines(&sb, entries, func(e wordlist.Entry) string { return e.Username })
	case "passwords":
		wordlist.WriteLines(&sb, entries, func(e wordlist.Entry) string { return e.Password })
	case "combos":
		wordlist.WriteCombos(&sb, entries)
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
	_, _ = w.Write([]byte(sb.String()))
}

// ==== /api/intel/payloads and /api/intel/payload =================

type payloadsResponse struct {
	GeneratedAt string       `json:"generatedAt"`
	WindowHours int          `json:"windowHours"`
	Total       int          `json:"total"`              // true distinct-payload count in window
	Returned    int          `json:"returned,omitempty"` // rows actually returned (page size)
	Rows        []payloadRow `json:"rows"`
}

// payloadRow is one artifact hash. URL/Actor/Session/SrcIP/TS describe
// the most recent record, and the *Count fields and Occurrences describe
// observations across the window.
type payloadRow struct {
	SHA256       string `json:"sha256"`
	Origin       string `json:"origin,omitempty"`
	Transfer     string `json:"transfer,omitempty"` // archived Cowrie transfer in the selected window
	URL          string `json:"url,omitempty"`      // last-seen URL
	Status       string `json:"status,omitempty"`   // last-seen status
	SizeBytes    int64  `json:"sizeBytes"`
	Actor        string `json:"actor,omitempty"`   // last-seen actor
	Session      string `json:"session,omitempty"` // last-seen session
	SrcIP        string `json:"srcIp,omitempty"`   // last-seen src IP
	TS           string `json:"ts"`                // last-seen timestamp
	FirstTS      string `json:"firstTs,omitempty"` // first-seen timestamp
	Occurrences  int    `json:"occurrences"`       // artifact records for this hash
	URLCount     int    `json:"urlCount"`          // distinct URLs
	IPCount      int    `json:"ipCount"`           // distinct source IPs
	ActorCount   int    `json:"actorCount"`        // distinct actors
	SessionCount int    `json:"sessionCount"`      // distinct sessions
	HasLocal     bool   `json:"hasLocal"`
	// Shareable is the server's verdict: bazaar.Vet-eligible and not yet
	// uploaded (bazaar_gate.go), judged for the whole sha group. The client must
	// not re-derive this from Origin: Origin is the newest row only, and a
	// payload seen by both the cowrie hook and our quarantine fetch would lose
	// its share button on the coin-flip of which sighting landed last. It is
	// no longer the SharePolicy pre-filter, which offered SSH keys and
	// unconfirmed blobs the upload handler refused. The handler's own Vet run
	// still has the final say.
	Shareable bool `json:"shareable"`
}

func (s *Server) handleIntelPayloads(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 168) // 7d default
	since := time.Now().Add(-time.Duration(windowHours) * time.Hour)
	// Default 200, accept 1..1000; values above 1000 clamp to 1000
	// rather than silently falling back to the default.
	limit := 200
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 {
		if n > 1000 {
			n = 1000
		}
		limit = n
	}
	// Shareability is computed server-side against the SAME policy the CLI's
	// candidate query uses, so the dashboard's share button and `share bazaar`
	// can't disagree about which payloads exist (they did: two droppers the CLI
	// selected had no button, because the client re-derived eligibility from the
	// newest row's origin).
	arts, err := s.st.ListArtifactsAggregatedSince(since, limit, s.bazaarSharePolicy())
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	// The policy above only says a payload MAY be considered. The flag the
	// library's Upload buttons act on is Vet's verdict on the same pool the
	// MalwareBazaar panel shows: the pre-filter alone offered SSH keys and
	// unconfirmed blobs the upload handler then refused. If the evaluation
	// fails, nothing is offered (fail closed) rather than failing the library.
	eligible := map[string]bool{}
	if set, cerr := s.bazaarCandidatesCached(); cerr != nil {
		logOperationError("bazaar candidates", cerr)
	} else {
		eligible = set.Eligible
	}
	hashes := make([]string, len(arts))
	for i := range arts {
		hashes[i] = arts[i].SHA256
	}
	directions, err := s.st.PayloadTransferDirections(r.Context(), since, hashes)
	if err != nil {
		logOperationError("payload transfer direction", err)
	}
	rows := make([]payloadRow, 0, len(arts))
	for _, a := range arts {
		rows = append(rows, payloadRow{
			SHA256:       a.SHA256,
			Origin:       a.Origin,
			Transfer:     directions[a.SHA256].Label(),
			URL:          a.LastURL,
			Status:       a.Status,
			SizeBytes:    a.SizeBytes,
			Actor:        actor.TrimActorPrefix(a.LastActor),
			Session:      a.LastSession,
			SrcIP:        a.LastSrcIP,
			TS:           a.LastTS.UTC().Format(time.RFC3339),
			FirstTS:      a.FirstTS.UTC().Format(time.RFC3339),
			Occurrences:  a.Occurrences,
			URLCount:     a.URLCount,
			IPCount:      a.IPCount,
			ActorCount:   a.ActorCount,
			SessionCount: a.SessionCount,
			HasLocal:     a.HasLocal,
			Shareable:    a.Shareable && eligible[a.SHA256],
		})
	}
	// Total = true distinct-payload count for the window (not len(arts), which
	// is the LIMIT-capped page size). Returned = rows actually sent.
	total, err := s.st.CountDistinctPayloadsSince(since)
	if err != nil {
		httpError(w, "payload count", err, http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(payloadsResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		Total:       total,
		Returned:    len(rows),
		Rows:        rows,
	})
}

type payloadDetailResponse struct {
	SHA256    string             `json:"sha256"`
	URL       string             `json:"url,omitempty"`
	Origin    string             `json:"origin,omitempty"`
	Transfer  string             `json:"transfer,omitempty"` // archived Cowrie transfer across retained history
	Status    string             `json:"status,omitempty"`
	SizeBytes int64              `json:"sizeBytes"`
	Actor     string             `json:"actor,omitempty"`
	Session   string             `json:"session,omitempty"`
	SrcIP     string             `json:"srcIp,omitempty"`
	TS        string             `json:"ts,omitempty"`
	Inspect   payload.Inspection `json:"inspect"`
	// SizeMismatch is true when the on-disk file's size differs from the
	// recorded size — i.e. the bytes inspected do not hash to SHA256 (a known
	// cowrie SFTP race). DiskSizeBytes is the actual on-disk size in that case.
	SizeMismatch  bool  `json:"sizeMismatch,omitempty"`
	DiskSizeBytes int64 `json:"diskSizeBytes,omitempty"`
	// Shareable mirrors payloadRow.Shareable: the server's group-level verdict,
	// computed over every row for this sha. Origin above is the newest row only,
	// so the modal must not re-derive eligibility from it either.
	Shareable bool `json:"shareable"`
}

func (s *Server) handleIntelPayload(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	sha := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha")))
	if sha == "" {
		http.Error(w, "missing sha", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	a, err := s.st.GetArtifactBySHA(sha)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "artifact not found", http.StatusNotFound)
		return
	}
	if err != nil {
		// A real lookup error: log server-side, return a generic 500 — never
		// echo the raw DB error to the client.
		httpError(w, "payload detail", err, http.StatusInternalServerError)
		return
	}
	insp := payload.File(a.LocalPath)
	resp := payloadDetailResponse{
		SHA256:    a.SHA256,
		URL:       a.URL,
		Origin:    a.Origin,
		Status:    a.Status,
		SizeBytes: a.SizeBytes,
		Actor:     actor.TrimActorPrefix(a.ActorID),
		Session:   a.SessionID,
		SrcIP:     a.SrcIP,
		TS:        a.TS.UTC().Format(time.RFC3339),
		Inspect:   insp,
	}
	if directions, err := s.st.PayloadTransferDirections(r.Context(), time.Time{}, []string{a.SHA256}); err != nil {
		logOperationError("payload transfer direction", err)
	} else {
		resp.Transfer = directions[a.SHA256].Label()
	}
	// Integrity check: for some cowrie SFTP uploads, cowrie reports a shasum at
	// upload-event time, then keeps writing the outfile — so the on-disk bytes
	// (and size) end up NOT matching the recorded sha256. The inspector reads
	// the on-disk file, so its magic/strings/size would be labeled under a sha
	// they don't hash to. Detect the size divergence and flag it, and report
	// the ACTUAL on-disk size so the modal doesn't show e.g. 160 KB next to a
	// 1.88 MB file's strings.
	if insp.Error == "" && a.SizeBytes > 0 && insp.SizeBytes != a.SizeBytes {
		resp.SizeMismatch = true
		resp.DiskSizeBytes = insp.SizeBytes
	}
	// Group-level, not from `a` above: a is the newest row for the sha, and the
	// same payload is routinely recorded by both the cowrie hook and our own
	// quarantine fetch. A share-button gate reading a.Origin is a coin flip on
	// which sighting landed last. A lookup failure degrades to "not shareable"
	// (no button) rather than failing the whole modal.
	//
	// And, like the library row, the modal's button needs Vet's verdict, not
	// just the pre-filter: otherwise it offers an SSH key the upload refuses.
	if ok, serr := s.st.PayloadShareable(a.SHA256, s.bazaarSharePolicy()); serr != nil {
		logOperationError("payload shareable lookup", serr)
	} else if set, cerr := s.bazaarCandidatesCached(); cerr != nil {
		logOperationError("bazaar candidates", cerr)
	} else {
		resp.Shareable = ok && set.Eligible[a.SHA256]
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// ==== /api/intel/enrich ===========================================

type enrichResponse struct {
	GeneratedAt string          `json:"generatedAt"`
	IP          string          `json:"ip"`
	Results     []enrich.Result `json:"results"`
}

func (s *Server) handleIntelEnrich(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		http.Error(w, "missing ip", http.StatusBadRequest)
		return
	}
	// Validate strictly: a parseable, GLOBAL-unicast IP. Rejecting loopback,
	// private, link-local, unspecified and multicast keeps this endpoint from
	// being used to probe internal hosts via the enrichment providers (the
	// providers wouldn't return anything useful for those anyway).
	parsed := net.ParseIP(ip)
	if parsed == nil || !parsed.IsGlobalUnicast() || parsed.IsPrivate() ||
		parsed.IsLoopback() || parsed.IsLinkLocalUnicast() {
		http.Error(w, "invalid or non-public ip", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	resolver := enrich.NewResolver(s.st)
	resolver.Keys = s.keys // live key source: dashboard-saved keys apply without restart
	results := resolver.LookupAll(r.Context(), ip)

	_ = json.NewEncoder(w).Encode(enrichResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		IP:          ip,
		Results:     results,
	})
}

// ==== /api/ioc/list and /api/ioc/{csv,stix} =======================

type iocListResponse struct {
	GeneratedAt string `json:"generatedAt"`
	WindowHours int    `json:"windowHours"`
	// Present only when the windowed analysis was capped; see windowSample.
	Sampled    *windowSample   `json:"sampled,omitempty"`
	Kind       string          `json:"kind"`
	Total      int             `json:"total"`
	Indicators []ioc.Indicator `json:"indicators"`
}

// handleIOCList returns a JSON preview of the IOC set. Optionally
// filtered to a single kind via ?kind=ip|hash|url|user; ?limit caps
// the response so dashboard previews stay snappy.
func (s *Server) handleIOCList(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 24)
	events, evTotal, err := s.eventsForWindowCached(windowHours)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	discloseWindowTruncation(w, len(events), evTotal)
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	var kinds []ioc.Kind
	if kind != "" && kind != "all" {
		kinds = []ioc.Kind{ioc.Kind(kind)}
	}
	indicators := ioc.Collect(events, kinds)
	limit := 100
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 5000 {
		limit = n
	}
	total := len(indicators)
	if len(indicators) > limit {
		indicators = indicators[:limit]
	}
	_ = json.NewEncoder(w).Encode(iocListResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		WindowHours: windowHours,
		Sampled:     sampledWindow(len(events), evTotal),
		Kind:        kind,
		Total:       total,
		Indicators:  indicators,
	})
}

// handleIOCCSV streams indicators as RFC4180 CSV with an
// attachment Content-Disposition so the browser saves the file.
// Optionally filtered to a single kind.
func (s *Server) handleIOCCSV(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 24)
	events, total, err := s.eventsForWindowCached(windowHours)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	discloseWindowTruncation(w, len(events), total)
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	var kinds []ioc.Kind
	if kind != "" && kind != "all" {
		kinds = []ioc.Kind{ioc.Kind(kind)}
	}
	indicators := ioc.Collect(events, kinds)
	// The header above is lost the moment the browser saves the file, so the
	// same disclosure has to travel inside it.
	cov := ioc.Coverage{Analyzed: len(events), Total: total, WindowHours: windowHours}

	fname := "shardlure-ioc"
	if kind != "" && kind != "all" {
		fname += "-" + kind
	}
	fname += "-" + time.Now().UTC().Format("20060102T150405Z") + ".csv"

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
	if err := ioc.WriteCSVWithCoverage(w, indicators, cov); err != nil {
		// Best-effort: header already written, so nothing can be surfaced
		// to the browser — log for the operator instead.
		logOperationError("ioc csv write", err)
	}
}

// handleIOCSTIX streams a STIX 2.1 bundle of every indicator kind.
// Filtering by kind is intentionally not exposed for STIX: bundles
// are meant to be holistic snapshots that downstream TIPs can dedupe
// themselves.
func (s *Server) handleIOCSTIX(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	windowHours := windowHoursFromQuery(r.URL.Query().Get("window"), 24)
	events, total, err := s.eventsForWindowCached(windowHours)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	discloseWindowTruncation(w, len(events), total)
	indicators := ioc.Collect(events, nil)
	// As with the CSV: a saved bundle cannot carry the response header.
	cov := ioc.Coverage{Analyzed: len(events), Total: total, WindowHours: windowHours}

	fname := "shardlure-stix-" + time.Now().UTC().Format("20060102T150405Z") + ".json"
	w.Header().Set("Content-Type", "application/vnd.oasis.stix+json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
	if err := ioc.WriteSTIXWithCoverage(w, indicators, cov); err != nil {
		// Header already written; log-only, same as the CSV handler.
		logOperationError("ioc stix write", err)
	}
}

// handleIntelBazaar returns MalwareBazaar sharing stats and recent uploads.
func (s *Server) handleIntelBazaar(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	// Cap raised to 1000 (matching the payloads endpoint) so the dashboard can
	// fetch the COMPLETE upload set for client-side dedup. With the old 200 cap
	// and >200 uploads, the payload library's shared-set was incomplete and
	// already-shared samples were mis-counted as "pending".
	limit := 50
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		if v > 1000 {
			v = 1000
		}
		limit = v
	}

	// Uploaded/duplicate/last-upload come from the ledger. Pending is the
	// Vet-eligible count below, never a pre-filter count: the pre-filter
	// counted SSH keys and unconfirmed blobs Vet refuses (prod read
	// "pending: 3" with nothing left to upload).
	stats, err := s.st.BazaarUploadStats()
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	cands, err := s.bazaarCandidatesCached()
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}

	// One LEFT JOIN query instead of a GetArtifactBySHA point query per
	// upload row (the frontend polls this with limit=1000).
	uploads, err := s.st.ListBazaarUploadsWithArtifacts(limit)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}

	type bazaarUploadRow struct {
		SHA256     string   `json:"sha256"`
		UploadedAt string   `json:"uploadedAt"`
		Status     string   `json:"status"`
		MBURL      string   `json:"mbUrl,omitempty"`
		SizeBytes  int64    `json:"sizeBytes,omitempty"`
		Family     string   `json:"family,omitempty"`
		FileKind   string   `json:"fileKind,omitempty"`
		SrcIP      string   `json:"srcIp,omitempty"`
		Tags       []string `json:"tags,omitempty"`
	}

	rows := make([]bazaarUploadRow, 0, len(uploads))
	for _, u := range uploads {
		row := bazaarUploadRow{
			SHA256:     u.SHA256,
			UploadedAt: u.UploadedAt.UTC().Format(time.RFC3339),
			Status:     u.ResponseStatus,
			MBURL:      u.MBURL,
			SizeBytes:  u.SizeBytes,
			SrcIP:      u.SrcIP,
		}
		if u.SizeBytes > 0 || u.SrcIP != "" || u.LocalPath != "" {
			classifyMu.Lock()
			cls, cached := classifyCache[u.SHA256]
			classifyMu.Unlock()
			if cached {
				row.Family = cls.Family
				row.FileKind = cls.FileKind
				row.Tags = cls.Tags
			} else if u.LocalPath != "" {
				if _, serr := os.Stat(u.LocalPath); serr == nil {
					if cls, cerr := bazaar.Classify(u.LocalPath); cerr == nil {
						classifyMu.Lock()
						if len(classifyCache) >= 500 {
							for k := range classifyCache {
								delete(classifyCache, k)
								break
							}
						}
						classifyCache[u.SHA256] = cls
						classifyMu.Unlock()
						row.Family = cls.Family
						row.FileKind = cls.FileKind
						row.Tags = cls.Tags
					}
				}
			}
		}
		rows = append(rows, row)
	}

	type statsBlock struct {
		TotalUploaded int    `json:"totalUploaded"`
		Duplicates    int    `json:"duplicates"`
		Pending       int    `json:"pending"`
		LastUploadAt  string `json:"lastUploadAt,omitempty"`
	}
	sb := statsBlock{
		TotalUploaded: stats.TotalUploaded,
		Duplicates:    stats.Duplicates,
		Pending:       len(cands.Eligible),
	}
	if !stats.LastUploadAt.IsZero() {
		sb.LastUploadAt = stats.LastUploadAt.UTC().Format(time.RFC3339)
	}

	resp := struct {
		GeneratedAt string            `json:"generatedAt"`
		Stats       statsBlock        `json:"stats"`
		Uploads     []bazaarUploadRow `json:"uploads"`
		// Candidates is every unshared pool sample with bazaar.Vet's decision
		// and reason (eligible and rejected), newest first and capped at
		// maxBazaarCandidates; CandidatesTotal is the uncapped pool size.
		Candidates      []bazaarCandidateRow `json:"candidates"`
		CandidatesTotal int                  `json:"candidatesTotal"`
		// Configured reports whether an abuse.ch Auth-Key is set, so the panel
		// arms its Upload buttons only when the endpoint can actually upload
		// (mirrors the URLhaus panel).
		Configured bool `json:"configured"`
	}{
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		Stats:           sb,
		Uploads:         rows,
		Candidates:      cands.Rows,
		CandidatesTotal: cands.Total,
		Configured:      s.bazaarKeyLive() != "",
	}
	if resp.Candidates == nil {
		resp.Candidates = []bazaarCandidateRow{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// bazaarRecorderAdapter bridges store.BazaarUpload struct to the
// bazaar.UploadRecorder interface.
type bazaarRecorderAdapter struct{ st *store.Store }

func (a *bazaarRecorderAdapter) BazaarUploadRecorded(sha string) (bool, error) {
	return a.st.BazaarUploadRecorded(sha)
}
func (a *bazaarRecorderAdapter) RecordBazaarUpload(sha, status, mbURL string, at time.Time) error {
	return a.st.RecordBazaarUpload(store.BazaarUpload{
		SHA256: sha, UploadedAt: at, ResponseStatus: status, MBURL: mbURL,
	})
}

// handleBazaarUpload triggers a single-payload upload to MalwareBazaar.
func (s *Server) handleBazaarUpload(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	sha := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha")))
	if sha == "" {
		http.Error(w, "missing sha", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")

	bzKey := s.bazaarKeyLive()
	if bzKey == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "error": "bazaar API key not configured"})
		return
	}

	already, _ := s.st.BazaarUploadRecorded(sha)
	if already {
		// Another process (a CLI share run) may have written this ledger row;
		// drop the cached evaluation so the panel stops offering the sample now.
		s.bazaarCands.invalidate()
		json.NewEncoder(w).Encode(map[string]string{"status": "already_shared", "mbUrl": "https://bazaar.abuse.ch/sample/" + sha + "/"})
		return
	}

	// Same builder the panel's eligibility uses (bazaar_gate.go), so the row
	// the panel judged is the row submitted here. Share below still re-runs
	// Vet: the panel is advisory, this is the gate.
	cand, err := s.bazaarShareCandidate(r.Context(), sha)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "error": "artifact not found"})
		return
	}
	rec := &bazaarRecorderAdapter{st: s.st}
	var result *bazaar.Result
	var skipReason string
	opts := bazaar.Options{
		EvidenceDir:   s.evidenceDir,
		APIKey:        bzKey,
		Endpoint:      s.bazaarEndpointLive(),
		ExtraTags:     s.bazaarTagsLive(),
		MaxBytes:      s.bazaarMaxBytesLive(),
		FreshnessDays: s.bazaarFreshnessDaysLive(),
		OnProgress: func(_ bazaar.Candidate, _ bazaar.Classification, r *bazaar.Result, err error) {
			result = r
			// For a Vet/pre-flight skip, Share reports status="skipped" with
			// the human reason in err. Capture it so the operator sees WHY
			// (stale / benign / unconfirmed) instead of a bare "skipped".
			if r != nil && r.Status == "skipped" && err != nil {
				skipReason = err.Error()
			}
		},
	}

	// Server-side submission throttle: enforce a minimum gap between MB
	// uploads process-wide so a scripted/looped caller can't spam the API.
	// Waiting is cancellable when the HTTP client disconnects, and the lane is
	// released before Share performs network I/O.
	const minBazaarGap = 2 * time.Second
	if err := s.waitForBazaarSlot(r.Context(), minBazaarGap); err != nil {
		return
	}

	_, _, shareErr := bazaar.Share(r.Context(), rec, []bazaar.Candidate{cand}, opts)
	// A sample just shipped (or newly found in the ledger) leaves the pool; drop
	// the cached evaluation so the panel stops offering it now, not one TTL on.
	s.bazaarCands.invalidate()

	resp := struct {
		Status string `json:"status"`
		MBURL  string `json:"mbUrl,omitempty"`
		Error  string `json:"error,omitempty"`
	}{}
	if result != nil {
		resp.Status = result.Status
		resp.MBURL = result.SampleURL
		// Surface the local vet reason for a policy skip. It's honeypot-side
		// policy text (stale / benign / unconfirmed) — no secrets or IPs — so
		// it's safe to return, unlike upstream MB errors handled below.
		if result.Status == "skipped" && skipReason != "" {
			resp.Error = skipReason
		}
	} else if shareErr != nil {
		// Log the real upstream (MalwareBazaar) error server-side; return a
		// generic message so an admin-API response can't leak API tokens,
		// internal URLs, or upstream internals echoed back in an error string.
		logOperationError("bazaar share", shareErr)
		resp.Status = "error"
		resp.Error = "share failed — see server logs"
	} else {
		resp.Status = "skipped"
	}
	json.NewEncoder(w).Encode(resp)
}

func (s *Server) waitForBazaarSlot(ctx context.Context, gap time.Duration) error {
	s.bazaarMu.Lock()
	if s.bazaarGate == nil {
		s.bazaarGate = make(chan struct{}, 1)
	}
	gate := s.bazaarGate
	s.bazaarMu.Unlock()

	select {
	case gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-gate }()

	s.bazaarMu.Lock()
	wait := gap - time.Since(s.lastBazaarAt)
	hasPrevious := !s.lastBazaarAt.IsZero()
	s.bazaarMu.Unlock()
	if hasPrevious && wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}

	s.bazaarMu.Lock()
	s.lastBazaarAt = time.Now()
	s.bazaarMu.Unlock()
	return nil
}

// abuseReportRecorderAdapter bridges store's AbuseReport API to the argument
// list abuseipdb.ReportRecorder expects, keeping the abuseipdb package free of
// any store import (mirrors bazaarRecorderAdapter).
type abuseReportRecorderAdapter struct {
	st *store.Store
}

func (a *abuseReportRecorderAdapter) AbuseIPDBReported(ip string, within time.Duration) (bool, error) {
	return a.st.AbuseIPDBReported(ip, within)
}

func (a *abuseReportRecorderAdapter) RecordAbuseIPDBReport(ip, status string, score int, categories []int, at time.Time) error {
	return a.st.RecordAbuseIPDBReport(ip, status, score, categories, at)
}

// waitForAbuseReportSlot enforces the process-wide gap between single-report
// submissions without trapping a disconnected HTTP request in time.Sleep. The
// gate also makes acquisition itself cancellable when another request is
// already waiting for its slot.
func (s *Server) waitForAbuseReportSlot(ctx context.Context, gap time.Duration) error {
	s.abuseReportMu.Lock()
	if s.abuseReportGate == nil {
		s.abuseReportGate = make(chan struct{}, 1)
	}
	gate := s.abuseReportGate
	s.abuseReportMu.Unlock()

	select {
	case gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-gate }()

	s.abuseReportMu.Lock()
	wait := gap - time.Since(s.lastAbuseReportAt)
	hasPrevious := !s.lastAbuseReportAt.IsZero()
	s.abuseReportMu.Unlock()
	if hasPrevious && wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}

	s.abuseReportMu.Lock()
	s.lastAbuseReportAt = time.Now()
	s.abuseReportMu.Unlock()
	return nil
}

// acquireAbuseReportTarget serializes report attempts for one target from the
// initial ledger check through the upstream POST and successful ledger write.
// The context-aware channel makes a queued duplicate request cheap to cancel
// when its HTTP client disconnects.
func (s *Server) acquireAbuseReportTarget(ctx context.Context, ip string) (func(), error) {
	s.abuseReportTargetOnce.Do(func() {
		for i := range s.abuseReportTargetGates {
			s.abuseReportTargetGates[i] = make(chan struct{}, 1)
		}
	})
	h := fnv.New32a()
	_, _ = h.Write([]byte(ip))
	gate := s.abuseReportTargetGates[h.Sum32()%uint32(len(s.abuseReportTargetGates))]
	select {
	case gate <- struct{}{}:
		return func() { <-gate }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// handleAbuseIPDBReport reports a single confirmed brute-forcer (by primary IP)
// to AbuseIPDB. Opt-in and gated: it requires both abuseEnabled (config
// report_enabled) and a key (SHARDLURE_ABUSEIPDB_KEY). The Vet gate inside
// abuseipdb.Report hard-rejects admin/private/reserved IPs and anything that
// isn't a confirmed brute-force actor, so a mis-click can't file a bad report.
func (s *Server) handleAbuseIPDBReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		http.Error(w, "missing ip", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")

	abuseKey := s.abuseKeyLive()
	rewindow := s.abuseRewindowLive()
	if !s.abuseEnabledLive() {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "error": "AbuseIPDB reporting is disabled (set intel.abuseipdb.report_enabled)"})
		return
	}
	if abuseKey == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "error": "AbuseIPDB API key not configured (SHARDLURE_ABUSEIPDB_KEY)"})
		return
	}

	// Keep this target gate held until Report has either recorded a successful
	// submission or returned. The batch path acquires the same gate through the
	// orchestrator hook, closing the cross-endpoint dedup race.
	releaseTarget, err := s.acquireAbuseReportTarget(r.Context(), ip)
	if err != nil {
		return
	}
	defer releaseTarget()

	// Dedup early-out: if we reported this IP within the window, don't build its
	// evidence again. This check is protected by the same gate as the POST and
	// ledger write below.
	already, err := s.st.AbuseIPDBReported(ip, rewindow)
	if err != nil {
		httpError(w, "abuse report ledger", err, http.StatusInternalServerError)
		return
	}
	if already {
		json.NewEncoder(w).Encode(map[string]string{"status": "already_reported"})
		return
	}

	cand, err := s.reportCandidateForIP(r.Context(), ip)
	if err != nil {
		httpError(w, "report evidence", err, http.StatusInternalServerError)
		return
	}
	if cand.EventCount == 0 {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "error": "no actor for that IP"})
		return
	}

	var skipReason string
	var reportErr error
	opts := abuseipdb.Options{
		APIKey:      abuseKey,
		Endpoint:    s.abuseEndpoint,
		Categories:  s.abuseCategoriesLive(),
		Comment:     s.abuseCommentLive(),
		MinProbe:    s.abuseMinProbeLive(),
		Rewindow:    rewindow,
		Admin:       s.abuseAdmin,
		WaitForSlot: s.waitForAbuseReportSlot,
		OnProgress: func(_ abuseipdb.ReportCandidate, _ *abuseipdb.Result, err error) {
			if err != nil {
				// Vet skip reasons are honeypot-side policy text (no secrets/IPs
				// beyond the one the operator clicked), safe to surface.
				if strings.HasPrefix(err.Error(), "skip: ") {
					skipReason = strings.TrimPrefix(err.Error(), "skip: ")
				} else {
					reportErr = err
				}
			}
		},
	}
	rec := &abuseReportRecorderAdapter{st: s.st}
	reported, _, ferr := abuseipdb.Report(r.Context(), rec, []abuseipdb.ReportCandidate{cand}, opts)

	resp := struct {
		Status string `json:"status"`
		Error  string `json:"error,omitempty"`
	}{}
	switch {
	case reported > 0:
		resp.Status = "reported"
	case skipReason != "":
		resp.Status = "skipped"
		resp.Error = skipReason
	case reportErr != nil || ferr != nil:
		// Log the real AbuseIPDB error; return generic so the admin-API
		// response can't leak the key or upstream internals.
		if ferr == nil {
			ferr = reportErr
		}
		logOperationError("abuseipdb report", ferr)
		resp.Status = "error"
		resp.Error = "report failed — see server logs"
	default:
		resp.Status = "skipped"
	}
	json.NewEncoder(w).Encode(resp)
}

// ==== /api/intel/abuseipdb/report-all =============================

type reportAllResponse struct {
	Status   string `json:"status"`
	Reported int    `json:"reported"`
	Skipped  int    `json:"skipped"`
	Error    string `json:"error,omitempty"`
}

const abuseReportSelectionPath = "/api/intel/abuseipdb/report-selection"

type reportBatchEvent struct {
	IP     string             `json:"ip,omitempty"`
	Status string             `json:"status,omitempty"`
	Final  *reportAllResponse `json:"final,omitempty"`
}

// handleAbuseIPDBReportAll runs the same vetted, paced report pipeline for
// both the full batch API and the dashboard's confirmed, streaming selection.
func (s *Server) handleAbuseIPDBReportAll(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	abuseKey := s.abuseKeyLive()
	if !s.abuseEnabledLive() {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(reportAllResponse{Status: "error", Error: "AbuseIPDB reporting is disabled"})
		return
	}
	if abuseKey == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(reportAllResponse{Status: "error", Error: "AbuseIPDB API key not configured"})
		return
	}

	// Reject a concurrent batch before any actor/evidence queries. Those scans
	// are the expensive part of the request and serve no purpose when another
	// batch already owns the submission lane.
	if !s.abuseReportBatchMu.TryLock() {
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(reportAllResponse{Status: "error", Error: "batch report already in progress"})
		return
	}
	defer s.abuseReportBatchMu.Unlock()

	// The interactive route accepts only the IPs shown in the confirmation.
	// Never let refreshing suggestions expand the already-confirmed batch.
	selection := r.URL.Path == abuseReportSelectionPath
	var targets []string
	now := time.Now()
	if selection {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := decodeJSONBody(r, &targets, 4097); err != nil || len(targets) == 0 || len(targets) > 15 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(reportAllResponse{Status: "error", Error: "Confirm 1 to 15 displayed IPs"})
			return
		}
		seen := make(map[string]bool, len(targets))
		distinct := targets[:0]
		for _, ip := range targets {
			parsed := net.ParseIP(ip)
			if parsed == nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(reportAllResponse{Status: "error", Error: "Invalid IP address in selection"})
				return
			}
			key := parsed.String()
			if !seen[key] {
				seen[key] = true
				distinct = append(distinct, key)
			}
		}
		targets = distinct
	} else {
		var err error
		targets, err = s.st.ReportingIPs(r.Context(), now, 0)
		if err != nil {
			httpError(w, "api_intel", err, http.StatusInternalServerError)
			return
		}
	}
	// Only the independently vetted evidence of this IP and one source may
	// consume quota. Confirmation never expands to a newly discovered target.
	pairs, err := s.loadReportEvidence(r.Context(), targets, now)
	if err != nil {
		httpError(w, "report evidence", err, http.StatusInternalServerError)
		return
	}
	cands := make([]abuseipdb.ReportCandidate, 0, len(targets))
	for _, ip := range targets {
		cands = append(cands, s.chooseReportCandidate(ip, pairs[ip], now))
	}
	cands = abuseipdb.SelectCandidates(cands, s.abuseAdmin, s.abuseMinProbeLive(), time.Now())

	opts := abuseipdb.Options{
		APIKey:        abuseKey,
		Endpoint:      s.abuseEndpoint,
		Categories:    s.abuseCategoriesLive(),
		Comment:       s.abuseCommentLive(),
		MinProbe:      s.abuseMinProbeLive(),
		Rewindow:      s.abuseRewindowLive(),
		Admin:         s.abuseAdmin,
		AcquireTarget: s.acquireAbuseReportTarget,
		WaitForSlot:   s.waitForAbuseReportSlot,
	}
	rec := &abuseReportRecorderAdapter{st: s.st}
	ctx := r.Context()
	enc := json.NewEncoder(w)
	var send func(reportBatchEvent)
	if selection {
		batchCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		ctx = batchCtx
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		controller := http.NewResponseController(w)
		// A paced batch may outlast the server-wide write deadline. Bound
		// the wait for each write instead.
		send = func(event reportBatchEvent) {
			_ = controller.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if enc.Encode(event) != nil || controller.Flush() != nil {
				cancel()
			}
		}
		send(reportBatchEvent{Status: "started"})
		opts.OnProgress = func(c abuseipdb.ReportCandidate, _ *abuseipdb.Result, err error) {
			status := "reported"
			switch {
			case err == nil:
			case strings.HasPrefix(err.Error(), "skip:"):
				status = "skipped"
			default:
				status = "failed"
			}
			send(reportBatchEvent{IP: c.SrcIP, Status: status})
		}
	}
	reported, skipped, ferr := abuseipdb.Report(ctx, rec, cands, opts)

	resp := reportAllResponse{Status: "ok", Reported: reported, Skipped: skipped}
	if errors.Is(ferr, abuseipdb.ErrRateLimited) {
		logOperationError("abuseipdb report-all", ferr)
		if reported > 0 {
			resp.Status = "partial"
		} else {
			resp.Status = "rate_limited"
		}
		resp.Error = "AbuseIPDB rate limit reached; batch stopped before completion"
	} else if ferr != nil {
		logOperationError("abuseipdb report-all", ferr)
		resp.Status = "partial"
		resp.Error = "some reports failed — see server logs"
	}
	if selection {
		send(reportBatchEvent{Final: &resp})
	} else {
		_ = enc.Encode(resp)
	}
}

// ==== /api/intel/abuseipdb/suggestions ============================

type suggestionsResponse struct {
	GeneratedAt string `json:"generatedAt"`
	Enabled     bool   `json:"enabled"` // reporting armed (report_enabled + key)
	// Total is how many candidates passed the Vet gate; Returned is how many of
	// them this page carries. They differ once `limit` truncates the ranked list.
	Total       int                    `json:"total"`
	Returned    int                    `json:"returned"`
	Suggestions []abuseipdb.Suggestion `json:"suggestions"`
}

// handleAbuseIPDBSuggestions ranks the highest-value report targets: vetted
// brute-forcers scored by a composite priority (confidence + recency +
// aggression + breadth + volume), already-reported IPs excluded. Read-only —
// it never contacts AbuseIPDB. `enabled` tells the UI whether the per-row
// Report button will work (reporting armed) or whether the list is advisory.
func (s *Server) handleAbuseIPDBSuggestions(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	limit := 15
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 100 {
		limit = n
	}
	candidates, err := s.cachedReportCandidates(r.Context(), nil)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}
	inputs := make([]abuseipdb.SuggestInput, 0, len(candidates))
	for _, cand := range candidates {
		inputs = append(inputs, abuseipdb.SuggestInput{Cand: cand})
	}
	// Exclude IPs already reported within the re-report window so the list is
	// always actionable. Resolve the bounded set in one chunked, cancellable
	// store operation; a ledger error fails closed instead of presenting a
	// report button whose dedup state is unknown.
	rewindow := s.abuseRewindowLive()
	ips := make([]string, 0, len(inputs))
	for _, input := range inputs {
		ips = append(ips, input.Cand.SrcIP)
	}
	reportedIPs, err := s.st.AbuseIPDBReportedIPsContext(r.Context(), ips, rewindow)
	if err != nil {
		httpError(w, "abuse report ledger", err, http.StatusInternalServerError)
		return
	}
	alreadyReported := func(ip string) bool {
		return reportedIPs[ip]
	}
	// vetted = candidates that passed the gate, counted before `limit` truncated
	// the list. Total used to be len(sugg), i.e. the page size, so a run with more
	// vetted targets than the limit claimed the limit was the whole population.
	sugg, vetted := abuseipdb.Suggest(inputs, s.abuseAdmin, s.abuseMinProbeLive(), limit, time.Now(), alreadyReported)
	_ = json.NewEncoder(w).Encode(suggestionsResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Enabled:     s.abuseEnabledLive() && s.abuseKeyLive() != "",
		Total:       vetted,
		Returned:    len(sugg),
		Suggestions: sugg,
	})
}

// handleIntelTimeline returns recent events for the live timeline widget.
func (s *Server) handleIntelTimeline(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	limit := 50
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	since := time.Now().Add(-1 * time.Hour)
	events, err := s.st.EventsSince(since, limit)
	if err != nil {
		httpError(w, "api_intel", err, http.StatusInternalServerError)
		return
	}

	files, unavailable := s.fileObservationsForView(r.Context(), events)

	type timelineEvent struct {
		TS              string `json:"ts"`
		Activity        string `json:"activity,omitempty"`
		SFTPCloseReason string `json:"sftpCloseReason,omitempty"`
		Kind            string `json:"kind"`
		SrcIP           string `json:"srcIp"`
		Username        string `json:"username,omitempty"`
		Command         string `json:"command,omitempty"`
		Session         string `json:"session,omitempty"`
		Actor           string `json:"actor,omitempty"`
		Source          string `json:"source"`
	}
	rows := make([]timelineEvent, 0, len(events))
	for _, e := range events {
		if e == nil {
			continue
		}
		rows = append(rows, timelineEvent{
			Activity:        files[e.ID].Activity,
			SFTPCloseReason: files[e.ID].SFTPCloseReason,
			TS:              e.TS.UTC().Format(time.RFC3339),
			Kind:            string(e.Kind),
			SrcIP:           e.SrcIP,
			Username:        e.Username,
			Command:         e.Command,
			Session:         e.SessionID,
			Actor:           actor.TrimActorPrefix(e.ActorID),
			Source:          string(e.Source),
		})
	}
	resp := struct {
		GeneratedAt             string          `json:"generatedAt"`
		Events                  []timelineEvent `json:"events"`
		FileActivityUnavailable bool            `json:"fileActivityUnavailable,omitempty"`
	}{
		GeneratedAt:             time.Now().UTC().Format(time.RFC3339),
		Events:                  rows,
		FileActivityUnavailable: unavailable,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// File labels are optional decorations; a read failure must not suppress the
// session or timeline rows that were already read successfully.
func (s *Server) fileObservationsForView(ctx context.Context, events []*models.Event) (map[int64]store.FileObservation, bool) {
	read := s.st.FileObservations
	if s.testFileObservations != nil {
		read = s.testFileObservations
	}
	rows, err := read(ctx, events)
	if err != nil {
		if ctx.Err() == nil {
			logOperationError("file activity annotations", err)
		}
		return nil, true
	}
	return rows, false
}
