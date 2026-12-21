package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
)

func TestCanaryVisibility(t *testing.T) {
	s, _ := hasshTestServer(t)
	for _, tc := range []struct {
		name       string
		enabled    bool
		token, use string
		wantAPI    int
		wantPanel  bool
	}{
		{"off-authenticated", false, "operator", "operator", 404, false},
		{"on-tokenless-private", true, "", "", 403, false},
		{"on-tokenless-request", true, "operator", "", 401, false},
		{"on-invalid", true, "operator", "wrong", 401, false},
		{"on-authorized", true, "operator", "operator", 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The view is only registered when a fresh server opts in.
			opts := Options{CanaryEnabled: tc.enabled}
			if err := s.keys.Set(settings.KeyDashToken, tc.token); err != nil {
				t.Fatal(err)
			}
			v := New(s.st, s.keys, s.addr, opts)
			mux := v.routes()
			for _, path := range []string{"/api/canaries", "/"} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set(dashboardLookupHeader, "1")
				if tc.use != "" {
					req.AddCookie(&http.Cookie{Name: dashboardSessionCookie, Value: v.dashboardSessionValue(tc.use)})
				}
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if path == "/api/canaries" {
					if rec.Code != tc.wantAPI {
						t.Fatalf("api=%d want %d", rec.Code, tc.wantAPI)
					}
					if rec.Header().Get("Cache-Control") != "no-store" {
						t.Fatal("cacheable response")
					}
					if tc.wantAPI == 200 && strings.TrimSpace(rec.Body.String()) != `{"hits":[]}` {
						t.Fatalf("empty shape %q", rec.Body.String())
					}
				} else if got := strings.Contains(rec.Body.String(), `id="canary-panel"`); got != tc.wantPanel {
					t.Fatalf("panel visible=%t want %t", got, tc.wantPanel)
				}
			}
		})
	}
}

func TestCanaryAPIProjectionAndGates(t *testing.T) {
	s, st := hasshTestServer(t)
	if err := s.keys.Set(settings.KeyDashToken, "operator"); err != nil {
		t.Fatal(err)
	}
	v := New(st, s.keys, s.addr, Options{CanaryEnabled: true})
	mux := v.routes()
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	for i := range 23 {
		kind := []string{"http", "dns", "mcp", "credit_card", "decoy_ai"}[i%5]
		decoy := fmt.Sprintf("runbook-%d", i)
		if kind == "credit_card" {
			decoy = "billing fixture"
		}
		if err := st.RecordTypedCanaryHit(t.Context(), kind, [32]byte{byte(i + 1)}, "lab", decoy, now.Add(time.Duration(i)*time.Second), now.Add(time.Duration(i+1)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(method, target string, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	rec := read(http.MethodGet, "/api/canaries", "operator")
	var got struct {
		Hits []map[string]json.RawMessage `json:"hits"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || len(got.Hits) != 20 {
		t.Fatalf("page %d %s", rec.Code, rec.Body.String())
	}
	row := got.Hits[0]
	if len(row) != 5 || string(row["kind"]) != `"mcp"` || string(row["sensor"]) != `"lab"` || string(row["decoy"]) != `"runbook-22"` || string(row["triggeredAt"]) != `"2026-12-18T15:00:22Z"` || string(row["receivedAt"]) != `"2026-12-18T15:00:23Z"` {
		t.Fatalf("unexpected data: %s", rec.Body.String())
	}
	if r := read(http.MethodPost, "/api/canaries", "operator"); r.Code != 405 {
		t.Fatalf("POST %d", r.Code)
	}
	if r := read(http.MethodGet, "/api/canaries?token=operator", ""); r.Code != 401 {
		t.Fatalf("query auth %d", r.Code)
	}
	if r := read(http.MethodGet, "/api/dashboard", "operator"); strings.Contains(r.Body.String(), "runbook-") {
		t.Fatal("operator-only receipts leaked into default summary")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if r := read(http.MethodGet, "/api/canaries", "operator"); r.Code != 503 || strings.Contains(r.Body.String(), "runbook-") {
		t.Fatalf("unavailable %d %s", r.Code, r.Body.String())
	}
}

func TestCanaryPanelStates(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	if b, err := exec.CommandContext(t.Context(), node, "testdata/canary-panel.cjs").CombinedOutput(); err != nil {
		t.Fatalf("canary panel: %s: %v", b, err)
	}
}
