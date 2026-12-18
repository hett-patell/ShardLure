package web

import (
	"encoding/json"
	"net/http"
	"time"
)

type researchResponse struct {
	Note   string          `json:"note"`
	Tables []researchTable `json:"tables"`
}

type researchTable struct {
	Title   string        `json:"title"`
	Columns []string      `json:"columns"`
	Rows    []researchRow `json:"rows"`
}

type researchRow struct {
	Cells   []string `json:"cells"`
	Session string   `json:"session,omitempty"`
	Script  string   `json:"script,omitempty"`
}

func writeResearch(w http.ResponseWriter, response researchResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response)
}

func researchWindow(r *http.Request) (since, until time.Time) {
	until = time.Now().UTC()
	hours := min(windowHoursFromQuery(r.URL.Query().Get("window"), 24), 7*24)
	return until.Add(-time.Duration(hours) * time.Hour), until
}

func (s *Server) researchRequireToken(w http.ResponseWriter, r *http.Request) bool {
	cred := s.dashboardCredential()
	if cred.token == "" {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "This research action requires a configured dashboard token.", http.StatusForbidden)
		return false
	}
	return s.requireDashboardToken(w, r, cred)
}
