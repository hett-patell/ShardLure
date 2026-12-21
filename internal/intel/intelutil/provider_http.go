package intelutil

import (
	"errors"
	"net/http"
	"net/url"
)

var ErrProviderHTTPS = errors.New("provider endpoint must be an HTTPS URL without credentials or a fragment")

// CheckProviderHTTPS validates the original destination before sending keys or
// telemetry. A custom provider endpoint is still an operator trust decision.
func CheckProviderHTTPS(u *url.URL) error {
	if u == nil || u.Scheme != "https" || u.Hostname() == "" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return ErrProviderHTTPS
	}
	return nil
}

// DoProviderRequest does not follow redirects, even to the same host. Some
// provider credentials live in headers Go does not treat as sensitive or in
// a path/query that can become Referer. A 307/308 could also replay a POST.
func DoProviderRequest(client *http.Client, req *http.Request) (*http.Response, error) {
	if err := CheckProviderHTTPS(req.URL); err != nil {
		return nil, err
	}
	guarded := *client
	guarded.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return guarded.Do(req)
}
