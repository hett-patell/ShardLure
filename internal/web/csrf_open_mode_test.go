package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/networkshard/shardlure/internal/settings"
)

// Derive the test cases from route registrations so adding an operator route
// cannot accidentally leave a gap in the policy assertions.
func TestOperatorRoutesRejectTokenlessRequests(t *testing.T) {
	t.Setenv(settings.KeyDashToken, "")
	s := newAuthTestServer(t, "")
	s.canaryEnabled = true // include the opt-in receipt endpoint in the operator-route inventory
	mux := s.routes()
	src := readSource(t, "server.go")
	routes := regexp.MustCompile(`mux\.HandleFunc\("([^"]+)", s\.guard\(s\.`).FindAllStringSubmatch(src, -1)
	if len(routes) < 10 {
		t.Fatalf("found only %d operator routes", len(routes))
	}
	for _, m := range routes {
		r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:8080"+m[1], nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s tokenless operator request got %d, want 403", m[1], w.Code)
		}
	}
}

func TestExternalLookupsRequireOperatorToken(t *testing.T) {
	t.Setenv(settings.KeyDashToken, "")
	const token = "test-operator"
	for _, route := range []string{"/api/intel/payload/vt", "/api/intel/enrich"} {
		for _, tc := range []struct {
			token string
			code  int
		}{
			{"", http.StatusForbidden},
			{token, http.StatusBadRequest}, // missing lookup parameter; no external call
		} {
			s := newAuthTestServer(t, tc.token)
			r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+route, nil)
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			s.routes().ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Errorf("%s got %d, want %d", route, w.Code, tc.code)
			}
		}
	}
}
