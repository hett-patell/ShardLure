package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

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
