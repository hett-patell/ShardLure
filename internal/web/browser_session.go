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
)

const dashboardSessionCookie = "shardlure_session"
const dashboardLookupHeader = "X-ShardLure-Request"

// The session cookie is scoped to this server process and token generation.
// A cookie is not a reusable CLI bearer, and rotating the token invalidates
// every prior cookie without storing per-session state.
func (s *Server) dashboardSessionValue(token string) string {
	s.browserSessionOnce.Do(func() { rand.Read(s.browserSessionKey[:]) })
	mac := hmac.New(sha256.New, s.browserSessionKey[:])
	_, _ = io.WriteString(mac, token)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) writeDashboardSession(w http.ResponseWriter, token string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: dashboardSessionCookie, Value: s.dashboardSessionValue(token), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure,
	})
}

func (s *Server) hasDashboardSession(r *http.Request, expected string) bool {
	ck, err := r.Cookie(dashboardSessionCookie)
	return err == nil && matchDashboardToken(ck.Value, s.dashboardSessionValue(expected))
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
	expected := s.dashboardToken()
	if expected == "" && s.refuseUnauthenticatedDashboard(w, r) {
		return false
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Query().Has("token") {
		if expected != "" && r.Method == http.MethodGet && matchDashboardToken(r.URL.Query().Get("token"), expected) {
			_, secure, err := s.originPolicy.Expected(r)
			if err != nil {
				http.Error(w, "invalid request origin", http.StatusForbidden)
				return false
			}
			s.writeDashboardSession(w, expected, secure)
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
	if expected == "" || matchDashboardToken(dashboardHeaderToken(r), expected) || s.hasDashboardSession(r, expected) {
		return true
	}
	writeDashboardSignIn(w, r)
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

func (s *Server) signInDashboard(w http.ResponseWriter, r *http.Request, expected string) {
	_, secure, err := s.originPolicy.Expected(r)
	if err != nil || !s.sameOriginRequest(r) {
		http.Error(w, "same-origin sign-in required", http.StatusForbidden)
		return
	}
	if expected == "" {
		http.Error(w, "dashboard sign-in is not configured", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid sign-in form", http.StatusBadRequest)
		return
	}
	if !matchDashboardToken(r.PostForm.Get("token"), expected) {
		writeDashboardSignIn(w, r)
		return
	}
	s.writeDashboardSession(w, expected, secure)
	http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
}

func writeDashboardSignIn(w http.ResponseWriter, r *http.Request) {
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
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in · ShardLure</title><main><h1>Sign in to ShardLure</h1><form method="post" action="`+action+`"><label>Dashboard token <input name="token" type="password" autocomplete="current-password" required></label> <button type="submit">Sign in</button></form></main></html>`)
}
