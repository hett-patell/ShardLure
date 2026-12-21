package bazaar

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fakeProviderTransport func(*http.Request) (*http.Response, error)

func (f fakeProviderTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProviderPolicyRejectsPlaintext(t *testing.T) {
	client := NewClient("http://provider.invalid/")
	calls := 0
	client.hc.Transport = fakeProviderTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"query_status":"inserted"}`)), Request: req}, nil
	})
	_, err := client.Upload(context.Background(), "dummy", strings.NewReader("inert"), "fixture", Submission{})
	if err == nil || calls != 0 {
		t.Fatalf("plaintext provider endpoint: error=%v transport calls=%d", err, calls)
	}
}

func TestProviderPolicyDoesNotFollowRedirect(t *testing.T) {
	client := NewClient("https://provider.invalid/")
	calls := 0
	client.hc.Transport = fakeProviderTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://second.invalid/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"query_status":"inserted"}`)), Request: req}, nil
	})
	_, err := client.Upload(context.Background(), "dummy", strings.NewReader("inert"), "fixture", Submission{})
	if err == nil || calls != 1 {
		t.Fatalf("redirect response: error=%v transport calls=%d", err, calls)
	}
}
