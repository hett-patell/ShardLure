package web

import (
	"encoding/json"
	"net/http"
	"time"
)

// Explicit presentation fields. Do not serialize a storage row wholesale:
// adding a private field to the store must never publish it to the browser.
type canaryReceipt struct {
	Kind        string    `json:"kind"`
	Sensor      string    `json:"sensor"`
	Decoy       string    `json:"decoy"`
	TriggeredAt time.Time `json:"triggeredAt"`
	ReceivedAt  time.Time `json:"receivedAt"`
}

const canaryViewLimit = 20

func (s *Server) handleCanaries(w http.ResponseWriter, r *http.Request) {
	hits, err := s.st.RecentCanaryHits(r.Context(), canaryViewLimit)
	if err != nil {
		httpError(w, "canary receipts", err, http.StatusServiceUnavailable)
		return
	}
	out := make([]canaryReceipt, 0, len(hits))
	for _, h := range hits {
		out = append(out, canaryReceipt{Kind: h.Kind, Sensor: h.Sensor, Decoy: h.Decoy, TriggeredAt: h.TriggeredAt.UTC(), ReceivedAt: h.ReceivedAt.UTC()})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		Hits []canaryReceipt `json:"hits"`
	}{out})
}
