package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionPortReadHonorsCanceledRequest(t *testing.T) {
	s, _ := hasshTestServer(t)
	s.cowrieUnit = ""
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := s.sessionPortsCached(ctx, 0); !errors.Is(err, context.Canceled) || result != nil {
		t.Fatalf("canceled independently waiting request returned %+v, %v", result, err)
	}
}

func TestSessionPortSampleStatesAreExplicit(t *testing.T) {
	s, _ := hasshTestServer(t)
	s.cowrieUnit = ""
	result, err := s.sessionPortsCached(t.Context(), 1)
	if err != nil || result.PortConfigAvailable {
		t.Fatalf("absent local port configuration should be distinct from a known empty result: %+v, %v", result, err)
	}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/intel/session-ports?window=bogus", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown requested window = %d, want 400", rec.Code)
	}
}

func TestSessionPortFreshnessStartsAfterBoundedRead(t *testing.T) {
	end := time.Now()
	entry := sessionPortCache{
		value:    &sessionPortResponse{WindowEnd: end.Add(-statsTTL)},
		cachedAt: end,
	}
	if got := entry.fresh(end.Add(statsTTL-time.Nanosecond), statsTTL); got == nil {
		t.Fatal("completed snapshot should not have expired based on its earlier analysis cutoff")
	}
	if got := entry.fresh(end.Add(statsTTL), statsTTL); got != nil {
		t.Fatal("snapshot remained fresh past its TTL")
	}
}
