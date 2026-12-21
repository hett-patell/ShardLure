package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/networkshard/shardlure/internal/settings"
)

// Fixture helper for the existing gate tests, which also exercise unrelated
// token strings. Production always uses the snapshot it actually verified.
func (s *Server) dashboardSessionValue(token string) string {
	cred := s.dashboardCredential()
	cred.token = token
	return cred.sessionValue()
}

func TestBrowserSignInUsesDistinctSessionCredential(t *testing.T) {
	const token = "operator-test-value"
	s := newAuthTestServer(t, token)
	w := httptest.NewRecorder()
	handler := securityHeaders(s.routes())
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://example.test/intel", nil))
	if w.Code != http.StatusUnauthorized || w.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatal("sign-in form must allow the browser to send its same-origin POST's Origin")
	}
	values := url.Values{"token": {token}}
	r := httptest.NewRequest(http.MethodPost, "https://example.test/intel", strings.NewReader(values.Encode()))
	r.Header.Set("Origin", "https://example.test")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/intel" || len(cookies) != 1 {
		t.Fatalf("invalid sign-in response: status %d, %d cookies", w.Code, len(cookies))
	}
	if c := cookies[0]; !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Value == token {
		t.Error("sign-in cookie must be protected and distinct from the operator token")
	}
	r = httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	r.AddCookie(cookies[0])
	if !s.requirePageAuth(httptest.NewRecorder(), r) || !s.requireDashboardAuth(httptest.NewRecorder(), r) {
		t.Error("signed-in browser could not navigate and read API")
	}
}

func TestLegacyBrowserTokenQueryNeverSurvivesNavigation(t *testing.T) {
	const token = "operator-test-value"
	s := newAuthTestServer(t, token)
	u := "https://example.test/intel?token=" + token
	login := httptest.NewRequest(http.MethodGet, u, nil)
	first := httptest.NewRecorder()
	s.requirePageAuth(first, login)
	cookies := first.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("legacy valid sign-in URL should establish a session")
	}
	again := httptest.NewRequest(http.MethodGet, u, nil)
	again.AddCookie(cookies[0])
	w := httptest.NewRecorder()
	if s.requirePageAuth(w, again) || w.Header().Get("Location") != "/intel" ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("signed-in browser did not get a clean redirect, status %d", w.Code)
	}
}

func TestDashboardScriptsNeverStoreOrAppendOperatorToken(t *testing.T) {
	for _, page := range []string{indexHTML, intelHTML} {
		for _, needle := range []string{
			"sessionStorage.getItem('shardlure_token')", "sessionStorage.setItem('shardlure_token'",
			"function withToken(", "new URLSearchParams(location.search).get('token')",
		} {
			if strings.Contains(page, needle) {
				t.Errorf("page still uses a browser-visible bearer (%s)", needle)
			}
		}
	}
}

func TestBrowserSignInRejectsNonmatchingOrigin(t *testing.T) {
	const token = "operator-test-value"
	s := newAuthTestServer(t, token)
	r := httptest.NewRequest(http.MethodPost, "https://example.test/intel", strings.NewReader(url.Values{"token": {token}}.Encode()))
	r.Header.Set("Origin", "https://other.example.test")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Fatal("a foreign sign-in origin was not refused")
	}
}

func TestCookieOperatorLookupRequiresExplicitBrowserFetch(t *testing.T) {
	const token = "operator-test-value"
	s := newAuthTestServer(t, token)
	guarded := s.guard(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	for _, tc := range []struct {
		mark string
		code int
	}{{"", http.StatusForbidden}, {"1", http.StatusNoContent}} {
		r := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
		r.AddCookie(&http.Cookie{Name: dashboardSessionCookie, Value: s.dashboardSessionValue(token)})
		r.Header.Set(dashboardLookupHeader, tc.mark)
		w := httptest.NewRecorder()
		guarded(w, r)
		if w.Code != tc.code {
			t.Errorf("cookie lookup got %d, want %d", w.Code, tc.code)
		}
	}
}

// Compare process-local generation values after legitimate settings changes.
// No historical session credential is sent in a request.
func TestDashboardSessionGenerationFollowsCredentialTransitions(t *testing.T) {
	const fallback = "local-environment-fixture"
	t.Setenv(settings.KeyDashToken, fallback)
	s := newAuthTestServer(t, "")
	save := func(value, action string) {
		t.Helper()
		data, err := json.Marshal(saveRequest{Key: settings.KeyDashToken, Value: value, Action: action})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.handleSettingsSave(w, httptest.NewRequest(http.MethodPost, "/api/settings/save", bytes.NewReader(data)))
		if w.Code != http.StatusOK {
			t.Fatalf("settings fixture returned %d", w.Code)
		}
	}
	stamp := func() string { return s.dashboardCredential().sessionValue() }
	first := stamp()
	save("local-saved-fixture", "")
	saved := stamp()
	save("", "clear")
	if got := stamp(); s.dashboardToken() != fallback || got == first || got == saved {
		t.Fatal("returning to the environment credential must start a new generation")
	}
	save("local-saved-fixture", "")
	if stamp() == saved {
		t.Fatal("reusing a prior token must not reuse its generation")
	}
	// A source transition matters even when the text matches. In contrast,
	// submitting the same saved value twice is not a transition.
	save(fallback, "")
	sameText := stamp()
	save(fallback, "")
	if stamp() != sameText {
		t.Fatal("a no-op save revoked the current generation")
	}
	save("", "clear")
	if stamp() == sameText {
		t.Fatal("clearing an equal-valued override must revoke its saved generation")
	}
	env := stamp()
	save("", "clear")
	if stamp() != env {
		t.Fatal("clearing an absent override revoked the current generation")
	}
	// Do not depend on a reader observing intermediate credentials.
	save("local-transient-fixture", "")
	save("", "clear")
	if stamp() == env {
		t.Fatal("missed a transition between observations")
	}

	beforeRotation := stamp()
	w := httptest.NewRecorder()
	s.handleTokenRotate(w, httptest.NewRequest(http.MethodPost, "/api/settings/token/rotate", nil))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || len(cookies) != 1 || cookies[0].Value != stamp() {
		t.Fatal("rotation must issue a session for its new generation")
	}
	save("", "clear")
	if stamp() == beforeRotation {
		t.Fatal("rotation followed by clear restored the previous generation")
	}
	// Fresh sign-in with the effective fallback yields the current credential.
	login := httptest.NewRequest(http.MethodPost, "https://example.test/intel", strings.NewReader(url.Values{"token": {fallback}}.Encode()))
	login.Header.Set("Origin", "https://example.test")
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	signedIn := httptest.NewRecorder()
	s.routes().ServeHTTP(signedIn, login)
	fresh := signedIn.Result().Cookies()
	if signedIn.Code != http.StatusSeeOther || len(fresh) != 1 || fresh[0].Value != stamp() {
		t.Fatal("fallback sign-in did not establish the current generation")
	}
}
