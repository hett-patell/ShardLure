package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/networkshard/shardlure/internal/settings"
)

const operatorTestToken = "test-only-operator-token"

func setOperatorTestToken(t *testing.T, s *Server) {
	t.Helper()
	if err := s.keys.Set(settings.KeyDashToken, operatorTestToken); err != nil {
		t.Fatal(err)
	}
}

func operatorTestRequest(r *http.Request) *http.Request {
	r.Header.Set("Authorization", "Bearer "+operatorTestToken)
	return r
}

func TestOperatorGuardRequiresConfiguredToken(t *testing.T) {
	t.Setenv(settings.KeyDashToken, "")
	s := newAuthTestServer(t, "")
	s.addr = "127.0.0.1:8080"
	const token = "example-test-token"
	guarded := s.guard(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	check := func(token string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/", nil)
		r.RemoteAddr = "127.0.0.1:42123"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		guarded(w, r)
		if w.Code != want {
			t.Errorf("operator guard returned %d, want %d", w.Code, want)
		}
	}
	check("", http.StatusForbidden)
	if err := s.keys.Set(settings.KeyDashToken, token); err != nil {
		t.Fatal(err)
	}
	check(token, http.StatusNoContent)
}

func TestDashboardTokenStillRequiredAfterPolicyChange(t *testing.T) {
	t.Setenv(settings.KeyDashToken, "")
	s := newAuthTestServer(t, "")
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	for _, addr := range []string{"0.0.0.0:8080", "[::]:8080", "example.invalid:8080", "203.0.113.12:8080"} {
		s.addr = addr
		if s.requireDashboardAuth(httptest.NewRecorder(), r) ||
			s.requirePageAuth(httptest.NewRecorder(), r) {
			t.Errorf("auth policy left %s open without a token", addr)
		}
	}
	s.addr = "192.168.1.3:8080"
	if !s.requireDashboardAuth(httptest.NewRecorder(), r) ||
		!s.requirePageAuth(httptest.NewRecorder(), r) {
		t.Error("restricted private viewing should still work without a token")
	}
}

func TestClearingLastTokenPreservesProxyAccess(t *testing.T) {
	t.Setenv(settings.KeyDashToken, "")
	s := newAuthTestServer(t, operatorTestToken)
	s.addr = "192.168.1.2:8080"
	p, err := NewOriginPolicy("https://dashboard.example.test", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	s.originPolicy = p
	r := operatorTestRequest(httptest.NewRequest(http.MethodPost, "/api/settings/save",
		strings.NewReader(`{"key":"SHARDLURE_DASH_TOKEN","action":"clear"}`)))
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	if w.Code != http.StatusConflict || s.dashboardToken() != operatorTestToken {
		t.Fatalf("last token clear left proxy deployment without operator access: status %d", w.Code)
	}
}
