package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/networkshard/shardlure/internal/settings"
)

const dashboardSessionCookie = "shardlure_session"
const dashboardLookupHeader = "X-ShardLure-Request"

// A request proves and issues credentials against one immutable generation.
// The signing key changes on a saved-token transition even if an old token
// string is reused or an equal-valued environment fallback becomes effective.
type dashboardCredential struct {
	token      string
	sessionKey [32]byte
}

func (s *Server) dashboardCredential() dashboardCredential {
	s.browserSessionMu.RLock()
	defer s.browserSessionMu.RUnlock()
	return s.dashboardCredentialLocked()
}

func (s *Server) dashboardCredentialLocked() dashboardCredential {
	s.browserSessionOnce.Do(func() { rand.Read(s.browserSessionKey[:]) })
	return dashboardCredential{token: s.dashboardToken(), sessionKey: s.browserSessionKey}
}

// setDashboardToken is the only runtime writer of the dashboard token.
// Hold the same lock that readers use across persistence and key rotation;
// relying on a request to observe the intermediate value misses A → B → A.
func (s *Server) setDashboardToken(value string) (dashboardCredential, error) {
	s.browserSessionMu.Lock()
	defer s.browserSessionMu.Unlock()
	previous := s.dashboardCredentialLocked()
	hadOverride := s.keys.HasDB(settings.KeyDashToken)
	if err := s.keys.Set(settings.KeyDashToken, value); err != nil {
		return dashboardCredential{}, err
	}
	if previous.token != s.dashboardToken() || hadOverride != (value != "") {
		rand.Read(s.browserSessionKey[:])
	}
	return s.dashboardCredentialLocked(), nil
}

func (c dashboardCredential) sessionValue() string {
	mac := hmac.New(sha256.New, c.sessionKey[:])
	_, _ = io.WriteString(mac, c.token)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (c dashboardCredential) writeSession(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: dashboardSessionCookie, Value: c.sessionValue(), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure,
	})
}

func (c dashboardCredential) hasSession(r *http.Request) bool {
	ck, err := r.Cookie(dashboardSessionCookie)
	return err == nil && matchDashboardToken(ck.Value, c.sessionValue())
}

func dashboardHeaderToken(r *http.Request) string {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if strings.TrimSpace(token) == "" {
		token = r.Header.Get("X-ShardLure-Token")
	}
	return token
}

// requirePageAuth exchanges the browser's form credential for an HttpOnly
// session. Legacy URL sign-in is cleaned even with a valid existing cookie;
// it is not suitable for new bookmarks or URLs that a proxy might log.
func (s *Server) requirePageAuth(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	expected := s.dashboardCredential()
	if expected.token == "" && s.refuseUnauthenticatedDashboard(w, r) {
		return false
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Query().Has("token") {
		if expected.token != "" && r.Method == http.MethodGet && matchDashboardToken(r.URL.Query().Get("token"), expected.token) {
			_, secure, err := s.originPolicy.Expected(r)
			if err != nil {
				http.Error(w, "invalid request origin", http.StatusForbidden)
				return false
			}
			expected.writeSession(w, secure)
		}
		stripDashboardTokenQuery(w, r)
		return false
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/" || r.URL.Path == "/intel") {
		s.signInDashboard(w, r, expected)
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if expected.token == "" || matchDashboardToken(dashboardHeaderToken(r), expected.token) || expected.hasSession(r) {
		return true
	}
	s.writeDashboardSignIn(w, r, false)
	return false
}

func stripDashboardTokenQuery(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	q.Del("token")
	clean := url.URL{Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: q.Encode()}
	target := clean.String()
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") {
		target = "/"
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) signInDashboard(w http.ResponseWriter, r *http.Request, expected dashboardCredential) {
	_, secure, err := s.originPolicy.Expected(r)
	if err != nil || !s.sameOriginRequest(r) {
		http.Error(w, "same-origin sign-in required", http.StatusForbidden)
		return
	}
	if expected.token == "" {
		http.Error(w, "dashboard sign-in is not configured", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid sign-in form", http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("action") == "sign-out" {
		http.SetCookie(w, &http.Cookie{
			Name: dashboardSessionCookie, Path: "/", MaxAge: -1,
			HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure,
		})
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	if !matchDashboardToken(r.PostForm.Get("token"), expected.token) {
		s.writeDashboardSignIn(w, r, true)
		return
	}
	expected.writeSession(w, secure)
	http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
}

func (s *Server) writeDashboardSignIn(w http.ResponseWriter, r *http.Request, rejected bool) {
	action := "/"
	if r.URL.Path == "/intel" {
		action = "/intel"
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="shardlure-dashboard"`)
	// no-referrer can turn a native form POST's Origin into "null".
	// Retain the origin for this same-origin form, never for other sites.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	// Only a fixed local form target and a normalized palette reach the public
	// template. Do not pass the request, settings snapshot, or dashboard data.
	_ = signInPage.Execute(w, struct {
		Action, Theme string
		Rejected      bool
	}{
		Rejected: rejected,
		Action:   action,
		Theme:    effectiveTheme(s.keys.Get(settings.KeyUITheme), s.keys.Get(settings.KeyUIMode)),
	})
}
