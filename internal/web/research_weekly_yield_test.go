package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
)

const testYieldPath = "/api/intel/research/seven-day-yield"

func requestWeek(t *testing.T, s *Server, method, query, auth string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, testYieldPath+query, nil)
	switch auth {
	case "bearer":
		r.Header.Set("Authorization", "Bearer week-token")
	case "cookie", "marked-cookie":
		r.AddCookie(&http.Cookie{Name: dashboardSessionCookie, Value: s.dashboardSessionValue("week-token")})
		if auth == "marked-cookie" {
			r.Header.Set(dashboardLookupHeader, "1")
		}
	}
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	return w
}

func TestWeeklyYieldAccessAndDates(t *testing.T) {
	s := newIntelTestServer(t, nil)
	if w := requestWeek(t, s, "GET", "", ""); w.Code != 403 {
		t.Fatalf("private bind with no token: %d", w.Code)
	}
	if err := s.keys.Set(settings.KeyDashToken, "week-token"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, query, auth string
		want                int
	}{
		{"GET", "", "", 401}, {"GET", "", "cookie", 403}, {"POST", "", "bearer", 405},
		{"GET", "?end_exclusive=invalid", "bearer", 400}, {"GET", "?end_exclusive=2399-12-01", "bearer", 400},
		{"GET", "?end_exclusive=2026-02-30", "bearer", 400}, {"GET", "?end_exclusive=0001-01-01", "bearer", 400},
		{"GET", "?end_exclusive=2025-01-01&end_exclusive=2025-01-09", "bearer", 400},
		{"GET", "?window=24h", "bearer", 400}, {"GET", "?end_exclusive=", "bearer", 400},
		{"GET", "?end_exclusive=%xx", "bearer", 400},
	} {
		w := requestWeek(t, s, tc.method, tc.query, tc.auth)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("method=%s query=%s auth=%s got=%d cache=%q, want %d", tc.method, tc.query, tc.auth, w.Code, w.Header().Get("Cache-Control"), tc.want)
		}
	}
}

func TestWeeklyYieldWindowAndPrivacy(t *testing.T) {
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: "week-token"})
	end := time.Date(2025, 2, 8, 0, 0, 0, 0, time.UTC)
	researchCoveredEvent(t, s.st, end.Add(-7*24*time.Hour), "sensitive-session")
	researchCoveredEvent(t, s.st, end, "not-included")
	w := requestWeek(t, s, "GET", "?end_exclusive=2025-02-08", "marked-cookie")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var got struct {
		Version int       `json:"schema_version"`
		Start   time.Time `json:"start_utc"`
		End     time.Time `json:"end_utc_exclusive"`
		Access  struct {
			Connected int `json:"connected_sessions"`
		} `json:"access"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || !got.Start.Equal(end.AddDate(0, 0, -7)) || !got.End.Equal(end) || got.Access.Connected != 1 {
		t.Fatalf("wrong report: %+v", got)
	}
	for _, secret := range []string{"sensitive-session", "not-included", "198.51.100.10", "week-token"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("report exposed private data")
		}
	}
	before := time.Now().UTC().Truncate(24 * time.Hour)
	w = requestWeek(t, s, "GET", "", "bearer")
	after := time.Now().UTC().Truncate(24 * time.Hour)
	if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || err != nil || (!got.End.Equal(before) && !got.End.Equal(after)) {
		t.Fatalf("default not seven previous complete UTC days: %d %s", w.Code, w.Body)
	}
	if err := s.st.Close(); err != nil {
		t.Fatal(err)
	}
	if w = requestWeek(t, s, "GET", "", "bearer"); w.Code != 503 || strings.Contains(w.Body.String(), "database") {
		t.Fatalf("closed store: %d %s", w.Code, w.Body)
	}
}

func TestWeeklyYieldBusyReportDoesNotQueue(t *testing.T) {
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: "week-token"})
	s.weeklyYieldMu.Lock()
	defer s.weeklyYieldMu.Unlock()
	w := requestWeek(t, s, "GET", "", "bearer")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("busy: %d %v", w.Code, w.Header())
	}
}

func TestWeeklyYieldBrowser(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	if out, err := exec.CommandContext(t.Context(), node, "testdata/weekly-yield.cjs").CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
}
