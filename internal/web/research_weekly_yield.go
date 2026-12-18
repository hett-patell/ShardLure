package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

// handleWeeklyYield serves only the aggregate store projection, never events,
// credentials, hashes, filenames or per-session rows. A mid-query error or a
// busy sensor is an unavailable report, not an empty week.
func (s *Server) handleWeeklyYield(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	values, specified := query["end_exclusive"]
	if err != nil || (len(query) != 0 && (!specified || len(query) != 1 || len(values) != 1 || values[0] == "")) {
		http.Error(w, "use only end_exclusive=YYYY-MM-DD (UTC), or omit it", http.StatusBadRequest)
		return
	}
	end, err := store.IntelYieldEndDate(query.Get("end_exclusive"), time.Now())
	if err != nil {
		http.Error(w, "end_exclusive must be a supported UTC date no later than today", http.StatusBadRequest)
		return
	}
	if !s.weeklyYieldMu.TryLock() {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Another weekly report is running. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	defer s.weeklyYieldMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	report, err := s.st.SevenDayIntelYield(ctx, end)
	if err != nil {
		httpError(w, "seven-day intel yield", err, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(report)
	}
}
