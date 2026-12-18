package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

type captureResponse struct {
	GeneratedAt string            `json:"generatedAt"`
	Summary     captureSummary    `json:"summary"`
	Artifacts   []captureArtifact `json:"artifacts"`
}

type captureSummary struct {
	SampledAt  string `json:"sampledAt,omitempty"`
	Total      int    `json:"total"`
	Fetched    int    `json:"fetched"`
	Capturing  int    `json:"capturing"`
	Failed     int    `json:"failed"`
	TotalBytes int64  `json:"totalBytes"`
	LastAt     string `json:"lastAt,omitempty"`
}

type captureArtifact struct {
	TS        string `json:"ts"`
	CreatedAt string `json:"createdAt"`
	SrcIP     string `json:"srcIp"`
	URL       string `json:"url"`
	Status    string `json:"status"`
	Origin    string `json:"origin"`
	SHA256    string `json:"sha256,omitempty"`
	SizeBytes int64  `json:"sizeBytes"`
	Detail    string `json:"detail,omitempty"`
}

// Cache only the history-wide figures, never the activity page or on-disk
// checks. A single in-flight scan serves all scopes; waiters can leave without
// waiting for the DB. Failures are not cached or presented as fresh.
type activitySummaryCache struct {
	mu      sync.Mutex
	summary captureSummary
	expires time.Time
	loading *activitySummaryFlight
}

type activitySummaryFlight struct {
	done chan struct{}
	out  captureSummary
	err  error
}

const activitySummaryTTL = 30 * time.Second

func (c *activitySummaryCache) get(ctx context.Context, bg *handlerDrain, load func(context.Context) (store.CaptureSummary, error)) (captureSummary, error) {
	if err := ctx.Err(); err != nil {
		return captureSummary{}, err
	}
	c.mu.Lock()
	if time.Now().Before(c.expires) {
		out := c.summary
		c.mu.Unlock()
		return out, nil
	}
	f := c.loading
	if f == nil {
		if !bg.enter() {
			c.mu.Unlock()
			return captureSummary{}, context.Canceled
		}
		f = &activitySummaryFlight{done: make(chan struct{})}
		c.loading = f
		go c.refresh(bg, f, load)
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return captureSummary{}, ctx.Err()
	case <-f.done:
		return f.out, f.err
	}
}

// The scan belongs to the server, not the first browser poll. Every caller,
// including the first, may leave without canceling other dashboards' reads.
func (c *activitySummaryCache) refresh(bg *handlerDrain, f *activitySummaryFlight, load func(context.Context) (store.CaptureSummary, error)) {
	defer bg.leave()
	started := time.Now()
	scanCtx, cancel := context.WithTimeout(bg.context(), 5*time.Second)
	sum, err := load(scanCtx)
	if err == nil {
		err = scanCtx.Err()
	}
	cancel()
	c.mu.Lock()
	if err == nil {
		f.out = projectCaptureSummary(sum)
		f.out.SampledAt = started.UTC().Format(time.RFC3339Nano)
		c.summary, c.expires = f.out, time.Now().Add(activitySummaryTTL)
	}
	f.err = err
	close(f.done)
	c.loading = nil
	c.mu.Unlock()
}

func projectCaptureSummary(sum store.CaptureSummary) captureSummary {
	out := captureSummary{Total: sum.Total, Fetched: sum.Fetched, Capturing: sum.Capturing, Failed: sum.Failed, TotalBytes: sum.TotalBytes}
	if !sum.LastTS.IsZero() {
		out.LastAt = sum.LastTS.UTC().Format(time.RFC3339)
	}
	return out
}

func (s *Server) handleCapture(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	if scope := r.URL.Query().Get("activity"); scope != "" {
		s.servePayloadActivity(w, r, scope)
		return
	}
	sum, err := s.st.CaptureSummaryContext(r.Context())
	if err != nil {
		httpError(w, "capture", err, http.StatusInternalServerError)
		return
	}
	resp := captureResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Summary:     projectCaptureSummary(sum),
	}
	rows, err := s.st.ListRecentArtifacts(35)
	if err != nil {
		httpError(w, "capture", err, http.StatusInternalServerError)
		return
	}
	for _, a := range rows {
		url := a.URL
		if strings.HasPrefix(url, "cowrie-download:") {
			url = "cowrie:" + strings.TrimPrefix(url, "cowrie-download:")
		}
		created := a.CreatedAt
		if created.IsZero() {
			created = a.TS
		}
		resp.Artifacts = append(resp.Artifacts, captureArtifact{
			TS:        a.TS.UTC().Format(time.RFC3339),
			CreatedAt: created.UTC().Format(time.RFC3339),
			SrcIP:     a.SrcIP,
			URL:       url,
			Status:    a.Status,
			Origin:    a.Origin,
			SHA256:    a.SHA256,
			SizeBytes: a.SizeBytes,
			Detail:    a.Detail,
		})
	}
	_ = json.NewEncoder(w).Encode(resp)
}
