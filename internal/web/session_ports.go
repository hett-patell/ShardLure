package web

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/networkshard/shardlure/internal/hostsvc"
)

// One cache slot per dashboard chip. Long windows never block the live view
// or add scans to startup, /api/dashboard or /api/intel.
var sessionPortHours = [...]int{1, 24, 7 * 24, 30 * 24, 90 * 24}

type sessionPortRow struct {
	Port     int `json:"port,omitempty"` // absent when the listener is unknown
	Sessions int `json:"sessions"`
}

type sessionPortResponse struct {
	WindowHours int              `json:"windowHours"`
	WindowStart time.Time        `json:"windowStart"`
	WindowEnd   time.Time        `json:"windowEnd"`
	Total       int              `json:"total"`
	Rows        []sessionPortRow `json:"rows"`
}

// Unlike the summary tiers, a window can sit idle for days. Wait for one
// fresh reading on expiry rather than displaying yesterday's "last hour".
// Each window has its own lock; published responses are immutable.
type sessionPortCache struct {
	mu    sync.Mutex
	value *sessionPortResponse
}

func (s *Server) sessionPortsCached(index int) (*sessionPortResponse, error) {
	cache := &s.sessionPorts[index]
	cache.mu.Lock()
	defer cache.mu.Unlock()

	hours := sessionPortHours[index]
	ttl := statsTTL
	if hours > 24 {
		ttl = lifetimeStatsTTL
	}
	end := time.Now().UTC()
	if v := cache.value; v != nil {
		if age := end.Sub(v.WindowEnd); age >= 0 && age < ttl {
			return v, nil
		}
	}

	ctx := s.bg.context()
	start := end.Add(-time.Duration(hours) * time.Hour)
	counts, err := s.st.SessionsPerPort(ctx, start, end)
	if err != nil {
		return nil, err
	}
	out := &sessionPortResponse{WindowHours: hours, WindowStart: start, WindowEnd: end}
	out.setCounts(counts, hostsvc.ConfiguredSSHPorts(ctx, s.cowrieUnit))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cache.value = out
	return out, nil
}

func (s *Server) handleSessionPorts(w http.ResponseWriter, r *http.Request) {
	hours := windowHoursFromQuery(r.URL.Query().Get("window"), 24)
	index := slices.Index(sessionPortHours[:], hours)
	if index < 0 {
		http.Error(w, "expected window 1h, 24h, 7d, 30d or 90d", http.StatusBadRequest)
		return
	}
	result, err := s.sessionPortsCached(index)
	if err != nil {
		httpError(w, "sessions per port", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

// Retain observed ports even after a listener is retired. Configuration can
// only add empty rows, never reassign or overwrite a real session.
func (out *sessionPortResponse) setCounts(counts map[int]int, configured []int) {
	for _, port := range configured {
		if _, ok := counts[port]; !ok {
			counts[port] = 0
		}
	}
	out.Rows = make([]sessionPortRow, 0, len(counts))
	out.Total = 0
	for port, n := range counts {
		out.Rows = append(out.Rows, sessionPortRow{Port: port, Sessions: n})
		out.Total += n
	}
	slices.SortFunc(out.Rows, func(a, b sessionPortRow) int {
		return cmp.Or(cmp.Compare(b.Sessions, a.Sessions), cmp.Compare(a.Port, b.Port))
	})
}
