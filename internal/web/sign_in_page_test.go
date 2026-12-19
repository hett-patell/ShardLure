package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/networkshard/shardlure/internal/settings"
)

func TestDashboardSignInPage(t *testing.T) {
	const token = "sign-in-test-fixture"
	s := newAuthTestServer(t, token)
	handler := securityHeaders(s.routes())
	for _, tc := range []struct{ name, path string }{{"activity", "/"}, {"intel", "/intel"}} {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			get := httptest.NewRecorder()
			handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, path+"?view=test", nil))
			if get.Code != http.StatusUnauthorized || get.Header().Get("Cache-Control") != "no-store" ||
				get.Header().Get("Referrer-Policy") != "same-origin" ||
				!strings.Contains(get.Header().Get("Content-Security-Policy"), "form-action 'self'") ||
				get.Header().Get("WWW-Authenticate") != `Bearer realm="shardlure-dashboard"` {
				t.Fatal("the sign-in challenge must retain its status and headers")
			}
			page := get.Body.String()
			for _, want := range []string{
				`data-theme="obsidian"`, `href="/themes.css`, `href="/fonts/fonts.css`, `class="brand-mark"`,
				`<main`, `<h1`, `<form method="post" action="` + path + `"`,
				`<label for="dashboard-token">Dashboard token</label>`, `<button type="submit"`,
			} {
				if !strings.Contains(page, want) {
					t.Errorf("missing %q", want)
				}
			}
			input := regexp.MustCompile(`<input\b[^>]*>`).FindString(page)
			for _, attr := range []string{`id="dashboard-token"`, `name="token"`, `type="password"`, `autocomplete="current-password"`, "required"} {
				if !strings.Contains(input, attr) {
					t.Errorf("token field is missing %q", attr)
				}
			}
			// The visual shell needs only public assets, never scripts, dashboard data or credentials.
			if strings.Contains(page, "<script") || strings.Contains(page, "/api/") || strings.Contains(page, token) {
				t.Error("the sign-in page must stay separate from the authenticated app")
			}
			for _, ref := range regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(page, -1) {
				u, err := url.Parse(ref[1])
				if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(ref[1], "/") {
					t.Errorf("unexpected non-local resource: %q", ref[1])
					continue
				}
				asset := httptest.NewRecorder()
				handler.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, u.RequestURI(), nil))
				if asset.Code != http.StatusOK {
					t.Errorf("public asset %s returned status %d", u.Path, asset.Code)
				}
			}

			// A rejected token gets actionable feedback without reflecting the input.
			wrong := url.Values{"token": {"mistyped-test-fixture"}}
			post := httptest.NewRequest(http.MethodPost, path, strings.NewReader(wrong.Encode()))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			post.Header.Set("Origin", "http://example.com")
			retry := httptest.NewRecorder()
			handler.ServeHTTP(retry, post)
			if retry.Code != http.StatusUnauthorized || len(retry.Result().Cookies()) != 0 ||
				!strings.Contains(retry.Body.String(), `role="alert">Dashboard token not accepted.`) ||
				strings.Contains(retry.Body.String(), wrong.Get("token")) {
				t.Fatalf("rejected token did not receive safe feedback (status %d)", retry.Code)
			}
		})
	}
}

func TestDashboardSignInShowsOnlyTheResolvedTheme(t *testing.T) {
	s := newAuthTestServer(t, "sign-in-test-fixture")
	handler := s.routes()
	for _, tc := range []struct{ stored, want string }{
		{"kiln", "kiln"}, {"meridian", "kiln"}, {"unknown-theme-fixture", "obsidian"},
	} {
		if err := s.keys.Set(settings.KeyUITheme, tc.stored); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		page := rec.Body.String()
		if !strings.Contains(page, `data-theme="`+tc.want+`"`) || (tc.stored != tc.want && strings.Contains(page, tc.stored)) {
			t.Errorf("stored theme %q: expected only the resolved %q theme", tc.stored, tc.want)
		}
	}
}
