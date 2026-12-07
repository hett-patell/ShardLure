package web

import (
	"database/sql"
	"errors"
	"net/http"
)

func (s *Server) handleCampaignTrail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.URL.Query().Get("id")
	if !campaignIDRe.MatchString(id) {
		http.Error(w, "invalid campaign ID", http.StatusBadRequest)
		return
	}
	trail, err := s.st.GetCampaignTrail(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		httpError(w, "campaign_trail", err, http.StatusInternalServerError)
		return
	}
	writeCampaignJSON(w, trail)
}
