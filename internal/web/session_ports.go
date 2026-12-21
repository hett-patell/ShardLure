package web

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/networkshard/shardlure/internal/hostsvc"
)

// One cache slot per dashboard chip. Long windows never block the live view
// or add scans to startup, /api/dashboard or /api/intel.
var sessionPortHours = [...]int{1, 24, 7 * 24, 30 * 24, 90 * 24}

const sessionPortRefreshTimeout = 8 * time.Second

type sessionPortRow struct {
	Port                 int  `json:"port,omitempty"` // absent when the listener is unknown
	Sessions             int  `json:"sessions"`
	Configured           bool `json:"configured,omitempty"`
	LoginSessions        int  `json:"loginSessions"`
	ShellRequestSessions int  `json:"shellRequestSessions"`
	ArchivedSFTPSessions int  `json:"archivedSFTPSessions"`
}

type sessionPortResponse struct {
	WindowHours         int              `json:"windowHours"`
	WindowStart         time.Time        `json:"windowStart"`
	WindowEnd           time.Time        `json:"windowEnd"`
	Total               int              `json:"total"`
	Rows                []sessionPortRow `json:"rows"`
	PortConfigAvailable bool             `json:"portConfigAvailable"`
}

type sessionPortRead struct {
	done  chan struct{}
	value *sessionPortResponse
	err   error
}

// Readers of an expired window share a bounded refresh, but each can stop
// waiting when their own request is canceled. Each window is independent.
type sessionPortCache struct {
	mu       sync.Mutex
	value    *sessionPortResponse
	cachedAt time.Time
	pending  *sessionPortRead
}

func (c *sessionPortCache) fresh(now time.Time, ttl time.Duration) *sessionPortResponse {
	if age := now.Sub(c.cachedAt); age >= 0 && age < ttl {
		return c.value
	}
	return nil
}

func (s *Server) sessionPortsCached(ctx context.Context, index int) (*sessionPortResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cache := &s.sessionPorts[index]
	hours := sessionPortHours[index]
	ttl := statsTTL
	if hours > 24 {
		ttl = lifetimeStatsTTL
	}

	cache.mu.Lock()
	if v := cache.fresh(time.Now(), ttl); v != nil {
		cache.mu.Unlock()
		return v, nil
	}
	pending := cache.pending
	if pending == nil {
		if !s.bg.enter() {
			cache.mu.Unlock()
			return nil, context.Canceled
		}
		pending = &sessionPortRead{done: make(chan struct{})}
		cache.pending = pending
		go s.refreshSessionPorts(cache, pending, hours)
	}
	cache.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-pending.done:
		return pending.value, pending.err
	}
}

func (s *Server) refreshSessionPorts(cache *sessionPortCache, pending *sessionPortRead, hours int) {
	defer s.bg.leave()
	ctx, cancel := context.WithTimeout(s.bg.context(), sessionPortRefreshTimeout)
	defer cancel()
	end := time.Now().UTC()
	start := end.Add(-time.Duration(hours) * time.Hour)
	behavior, err := s.st.SessionBehaviorPerPort(ctx, start, end)
	if err == nil {
		out := &sessionPortResponse{WindowHours: hours, WindowStart: start, WindowEnd: end}
		ports, available := hostsvc.ConfiguredSSHPorts(ctx, s.cowrieUnit)
		out.PortConfigAvailable = available
		counts := make(map[int]int, len(behavior))
		for port, b := range behavior {
			counts[port] = b.Connected
		}
		out.setCounts(counts, ports)
		for i := range out.Rows {
			row := &out.Rows[i]
			b := behavior[row.Port]
			row.LoginSessions, row.ShellRequestSessions, row.ArchivedSFTPSessions = b.Login, b.Shell, b.ArchivedSFTP
		}
		if err = ctx.Err(); err == nil {
			pending.value = out
		}
	}
	pending.err = err

	cache.mu.Lock()
	defer cache.mu.Unlock()
	if err == nil {
		cache.value, cache.cachedAt = pending.value, time.Now()
	}
	cache.pending = nil
	close(pending.done)
}

func (s *Server) handleSessionPorts(w http.ResponseWriter, r *http.Request) {
	raw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("window")))
	var hours int
	switch raw {
	case "1", "1h":
		hours = 1
	case "", "24", "24h", "1d":
		hours = 24
	case "168", "168h", "7d":
		hours = 7 * 24
	case "720", "720h", "30d":
		hours = 30 * 24
	case "2160", "2160h", "90d":
		hours = 90 * 24
	default:
		http.Error(w, "expected window 1h, 24h, 7d, 30d or 90d", http.StatusBadRequest)
		return
	}
	result, err := s.sessionPortsCached(r.Context(), slices.Index(sessionPortHours[:], hours))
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
		out.Rows = append(out.Rows, sessionPortRow{Port: port, Sessions: n, Configured: slices.Contains(configured, port)})
		out.Total += n
	}
	slices.SortFunc(out.Rows, func(a, b sessionPortRow) int {
		return cmp.Or(cmp.Compare(b.Sessions, a.Sessions), cmp.Compare(a.Port, b.Port))
	})
}
