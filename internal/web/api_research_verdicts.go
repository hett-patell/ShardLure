package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/intel/vt"
	"github.com/networkshard/shardlure/internal/store"
)

// handleResearchVerdicts renders the timestamped provider evidence for one
// exact SHA-256 from the local cache and evidence tables only. It never calls
// the provider: populating the cached report remains the single-hash lookup
// endpoint's job, so opening this view cannot spend VirusTotal quota.
func (s *Server) handleResearchVerdicts(w http.ResponseWriter, r *http.Request) {
	// Authenticate against one token snapshot and reuse it for the claims
	// decision. Provider history/cache evidence is readable in tokenless open
	// mode (like the rest of the intel views); operator-entered claims are
	// read and shown only for a request that proved a configured token. A
	// concurrent rotation can only hide claims, never expose them to a
	// tokenless caller.
	tokenSnapshot := s.dashboardCredential()
	if tokenSnapshot.token == "" {
		if !s.requireDashboardAuth(w, r) {
			return
		}
	} else if !s.requireDashboardToken(w, r, tokenSnapshot) {
		return
	}
	claimsVisible := tokenSnapshot.token != ""

	sha := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha")))
	if !verdictResearchSHA256(sha) {
		httpError(w, "research_verdicts", errors.New("missing or invalid sha"), http.StatusBadRequest)
		return
	}

	var current *vt.Verdict
	if v, ok := s.vtResolver().Cached(sha); ok {
		current = &v
	}
	history, err := s.st.PayloadIntelHistory(sha, vt.Source, 0)
	if err != nil {
		httpError(w, "research_verdicts", err, http.StatusInternalServerError)
		return
	}
	var claims []store.PayloadIntelClaim
	if claimsVisible {
		claims, err = s.st.PayloadIntelClaims(sha)
		if err != nil {
			httpError(w, "research_verdicts", err, http.StatusInternalServerError)
			return
		}
	}

	aliasRows, referenceRows := verdictResearchClaimRows(claims)
	resp := researchResponse{
		Note:   verdictResearchNote(current, history, len(aliasRows), len(referenceRows), claimsVisible),
		Tables: []researchTable{},
	}
	if current != nil {
		resp.Tables = append(resp.Tables, researchTable{
			Title:   "Cached provider report (" + vt.Source + ")",
			Columns: []string{"State", "Reported analysis", "Retrieved", "Verdict", "Malicious", "Suspicious", "Harmless", "Undetected", "Total engines", "Threat label", "Reference"},
			Rows:    []researchRow{{Cells: verdictResearchReportCells(*current)}},
		})
	}
	if len(history) > 0 {
		rows := make([]researchRow, 0, len(history))
		for _, obs := range history {
			rows = append(rows, researchRow{Cells: verdictResearchObservationCells(obs)})
		}
		resp.Tables = append(resp.Tables, researchTable{
			Title:   "Changed provider observations",
			Columns: []string{"Reported analysis", "Retrieved", "State", "Verdict", "Malicious", "Suspicious", "Harmless", "Undetected", "Total engines", "Threat label"},
			Rows:    rows,
		})
	}
	if len(aliasRows) > 0 {
		resp.Tables = append(resp.Tables, researchTable{
			Title:   "Operator-confirmed exact-hash family aliases",
			Columns: []string{"Alias", "Source", "Recorded"},
			Rows:    aliasRows,
		})
	}
	if len(referenceRows) > 0 {
		resp.Tables = append(resp.Tables, researchTable{
			Title:   "Operator-entered exact-hash report references",
			Columns: []string{"Reference", "Source", "Recorded"},
			Rows:    referenceRows,
		})
	}
	writeResearch(w, resp)
}

// verdictResearchNote states the evidence boundary: provider analysis and
// retrieval are different timestamps, "not found" is not "undetected", and
// nothing here was re-fetched while rendering.
func verdictResearchNote(current *vt.Verdict, history []store.PayloadIntelObservation, aliases, references int, claimsVisible bool) string {
	parts := make([]string, 0, 5)
	switch {
	case current == nil:
		parts = append(parts, "No cached provider report is stored for this exact SHA-256. The cache is filled only by an explicit operator-requested lookup; this view made no provider request.")
	case !current.Found:
		parts = append(parts, fmt.Sprintf("VirusTotal has no record for this SHA-256 (not found) as of retrieval %s. Not found is distinct from an analyzed file with undetected engines; no provider analysis time is reported.",
			verdictResearchTime(current.FetchedAt)))
	default:
		analysis := "not reported by the provider"
		if current.LastAnalysis != nil {
			analysis = verdictResearchTime(*current.LastAnalysis)
		}
		parts = append(parts, fmt.Sprintf("Provider analysis time %s; ShardLure retrieved the report %s. Engine labels are third-party claims that can change between observations, not local observations.",
			analysis, verdictResearchTime(current.FetchedAt)))
		if current.Malicious == 0 && current.Undetected > 0 {
			parts = append(parts, fmt.Sprintf("%d engine(s) did not detect the file; this is an analyzed result, not a missing provider record.", current.Undetected))
		}
	}
	if len(history) == 0 {
		parts = append(parts, "No changed-observation history is stored yet.")
	} else {
		parts = append(parts, fmt.Sprintf("%d distinct changed provider observation(s) are shown newest first; identical re-fetches are not repeated.", len(history)))
	}
	if claimsVisible {
		if aliases == 0 && references == 0 {
			parts = append(parts, "No operator-confirmed family aliases or operator-entered exact-hash report references are on file.")
		} else {
			parts = append(parts, "Family aliases are operator-confirmed exact-hash claims. Report references are operator-entered and were not fetched; validating URL syntax does not verify the remote report.")
		}
	}
	parts = append(parts, "Cached evidence only; no provider request was made.")
	return strings.Join(parts, " ")
}

func verdictResearchReportCells(v vt.Verdict) []string {
	state := "found"
	if !v.Found {
		state = "not found"
	}
	return []string{
		state,
		verdictResearchAnalysisText(v.LastAnalysis),
		verdictResearchTime(v.FetchedAt),
		v.Verdict,
		strconv.Itoa(v.Malicious),
		strconv.Itoa(v.Suspicious),
		strconv.Itoa(v.Harmless),
		strconv.Itoa(v.Undetected),
		strconv.Itoa(v.TotalEngine),
		v.ThreatLabel,
		v.Permalink,
	}
}

func verdictResearchObservationCells(obs store.PayloadIntelObservation) []string {
	state := "found"
	if !obs.Found {
		state = "not found"
	}
	return []string{
		verdictResearchAnalysisText(obs.AnalysisAt),
		verdictResearchTime(obs.RetrievedAt),
		state,
		obs.Verdict,
		strconv.Itoa(obs.Malicious),
		strconv.Itoa(obs.Suspicious),
		strconv.Itoa(obs.Harmless),
		strconv.Itoa(obs.Undetected),
		strconv.Itoa(obs.TotalEngines),
		obs.ThreatLabel,
	}
}

func verdictResearchClaimRows(claims []store.PayloadIntelClaim) (aliases, references []researchRow) {
	for _, claim := range claims {
		row := researchRow{Cells: []string{claim.Value, claim.Source, verdictResearchTime(claim.CreatedAt)}}
		switch claim.Type {
		case store.PayloadClaimFamilyAlias:
			aliases = append(aliases, row)
		case store.PayloadClaimReportReference:
			references = append(references, row)
		}
	}
	return aliases, references
}

func verdictResearchAnalysisText(at *time.Time) string {
	if at == nil {
		return "not reported"
	}
	return verdictResearchTime(*at)
}

func verdictResearchTime(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format(time.RFC3339)
}

func verdictResearchSHA256(s string) bool {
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

// verdictResearchNoteRequest is the explicit operator entry accepted by the
// write route. kind is "report" (value is an absolute http(s) report URL) or
// "alias" (value is a confirmed family name). source is optional and defaults
// to "operator". No submitted URL is ever fetched.
type verdictResearchNoteRequest struct {
	SHA    string `json:"sha"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Source string `json:"source"`
}

// handleResearchVerdictNote records one operator-confirmed claim about an
// exact SHA-256. The route is token-authenticated and method-guarded; the
// value is bounded inert text, never fetched or rendered as a live action.
func (s *Server) handleResearchVerdictNote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.researchRequireToken(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var req verdictResearchNoteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.SHA == "" {
		req.SHA = r.URL.Query().Get("sha")
	}
	kind := req.Kind
	claimType, ok := verdictResearchClaimType(kind)
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, `kind must be "report" or "alias"`, http.StatusBadRequest)
		return
	}
	claim, err := s.st.PutPayloadIntelClaim(req.SHA, claimType, req.Value, req.Source)
	if err != nil {
		if errors.Is(err, store.ErrPayloadIntelClaimInvalid) {
			w.Header().Set("Cache-Control", "no-store")
			msg := strings.TrimPrefix(err.Error(), store.ErrPayloadIntelClaimInvalid.Error()+": ")
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
		httpError(w, "research_verdict_note", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"sha":    claim.SHA256,
		"kind":   strings.TrimSpace(kind),
		"source": claim.Source,
	})
}

func verdictResearchClaimType(kind string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "report", store.PayloadClaimReportReference:
		return store.PayloadClaimReportReference, true
	case "alias", store.PayloadClaimFamilyAlias:
		return store.PayloadClaimFamilyAlias, true
	default:
		return "", false
	}
}
