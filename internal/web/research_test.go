package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/networkshard/shardlure/internal/settings"
)

func TestResearchSensitiveRoutesRequireToken(t *testing.T) {
	const prefix = "/api/intel/research/"
	mux := newIntelTestServer(t, nil).routes()
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "keys"},
		{http.MethodGet, "sensor-export"},
		{http.MethodPost, "sensor-compare"},
		{http.MethodPost, "verdict-note"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, prefix+tc.path, strings.NewReader(`{}`))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("without configured token: HTTP %d: %s", w.Code, w.Body)
			}
		})
	}
}

func TestResearchReadsUseDashboardAuthAndRejectWrites(t *testing.T) {
	const token = "local-research-test-token"
	mux := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token}).routes()
	for _, endpoint := range []string{"coverage", "outcomes", "archive", "behavior", "auth", "verdicts", "keys", "decoys", "sensor-export"} {
		t.Run(endpoint, func(t *testing.T) {
			path := "/api/intel/research/" + endpoint
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("unsigned read: HTTP %d: %s", w.Code, w.Body)
			}
			r := httptest.NewRequest(http.MethodPost, path, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w = httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("signed write: HTTP %d, Allow %q: %s", w.Code, w.Header().Get("Allow"), w.Body)
			}
		})
	}
}
