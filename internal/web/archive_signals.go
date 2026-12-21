package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"time"
)

//go:embed archive-signals.html
var archiveSignalsPanel string

// Deliberately no source IPs, filenames, links or external enrichments.
type archiveSignalView struct {
	ArchivedAt time.Time `json:"archivedAt"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"sizeBytes"`
	FirstHash  bool      `json:"firstHash"`
	ClosedSFTP bool      `json:"closedSftp"`
}

func (s *Server) handleArchiveSignals(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	rows, err := s.st.RecentArchiveSignals(ctx)
	if err != nil {
		httpError(w, "archive signals", err, http.StatusServiceUnavailable)
		return
	}
	out := make([]archiveSignalView, 0, len(rows))
	for _, v := range rows {
		out = append(out, archiveSignalView{v.ArchivedAt, v.SHA256, v.Size, v.FirstHash, v.ClosedSFTP})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		Signals []archiveSignalView `json:"signals"`
	}{out})
}
