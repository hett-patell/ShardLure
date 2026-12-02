package otx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const (
	testKey = "sensitive-api-key"
	testID  = "abc123abc123abc123abc123"
)

func testResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func testPulse(t *testing.T) Pulse {
	t.Helper()
	p, err := Build([]Evidence{testEvidence()})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClientCreateSendsOnlyReviewedPulse(t *testing.T) {
	p := testPulse(t)
	c := NewClient(testKey)
	calls := 0
	c.http.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		defer r.Body.Close()
		if r.Method != http.MethodPost || r.URL.String() != baseURL+createPulsePath ||
			r.Header.Get("X-OTX-API-KEY") != testKey || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("pulse creation did not use the authenticated create endpoint")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		reviewed, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != string(reviewed) || !strings.Contains(string(body), `"is_active":false`) || strings.Contains(string(body), testKey) {
			t.Fatalf("POST did not send exactly the reviewed historical indicators: %s", body)
		}
		return testResponse(http.StatusCreated, `{"id":"`+strings.ToUpper(testID)+`"}`), nil
	})
	if id, err := c.Create(context.Background(), p); err != nil || id != testID || calls != 1 {
		t.Fatalf("Create = %q, %v; calls = %d", id, err, calls)
	}
	p.Indicators[0].IsActive = nil
	if _, err := c.Create(context.Background(), p); err == nil || calls != 1 {
		t.Fatalf("URL indicator without inactive flag must not be sent; got %v, calls %d", err, calls)
	}
}

func TestClientCreateClassifiesOnlyDefinitiveRejections(t *testing.T) {
	p := testPulse(t)
	checks := []struct {
		name      string
		status    int
		body      string
		transport error
		rejected  bool
	}{
		{"bad request", 400, testKey, nil, true},
		{"unauthorized", 401, testKey, nil, true},
		{"forbidden", 403, testKey, nil, true},
		{"invalid", 422, testKey, nil, true},
		{"rate limited", 429, testKey, nil, true},
		{"unexpected 4xx", 409, testKey, nil, false},
		{"server error", 500, testKey, nil, false},
		{"bad JSON", 201, testKey, nil, false},
		{"trailing JSON", 201, `{"id":"` + testID + `"}{}`, nil, false},
		{"no ID", 201, `{"name":"` + testKey + `"}`, nil, false},
		{"bad ID", 201, `{"id":"` + testKey + `"}`, nil, false},
		{"oversized body", 201, `{"id":"` + testID + `"}` + strings.Repeat(" ", maxCreateResponse), nil, false},
		{"transport failure", 0, "", errors.New(testKey), false},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(testKey)
			calls := 0
			c.http.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				r.Body.Close()
				if tc.transport != nil {
					return nil, tc.transport
				}
				return testResponse(tc.status, tc.body), nil
			})
			id, err := c.Create(context.Background(), p)
			if id != "" || err == nil || errors.Is(err, ErrRejected) != tc.rejected || strings.Contains(err.Error(), testKey) || calls != 1 {
				t.Fatalf("Create = %q, %v; calls = %d", id, err, calls)
			}
		})
	}
}

func TestClientDoesNotFollowProviderRedirect(t *testing.T) {
	c := NewClient(testKey)
	calls := 0
	c.http.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		defer r.Body.Close()
		resp := testResponse(http.StatusSeeOther, "")
		resp.Header.Set("Location", "https://redirect.payloads.net/"+testKey)
		return resp, nil
	})
	id, err := c.Create(context.Background(), testPulse(t))
	if id != "" || err == nil || errors.Is(err, ErrRejected) || strings.Contains(err.Error(), testKey) || calls != 1 {
		t.Fatalf("redirected Create = %q, %v; calls = %d", id, err, calls)
	}
}

func TestClientFindRequiresCompleteExactMatchSearch(t *testing.T) {
	const name = "Historical payloads 2026-11-20 sample"
	matching := fmt.Sprintf(`{"name":%q,"id":%q,"public":1}`, name, testID)
	nonmatching := fmt.Sprintf(`{"name":%q,"id":"def456def456def456def456"}`, strings.ToLower(name))
	otherMatch := fmt.Sprintf(`{"name":%q,"id":"def456def456def456def456","public":true}`, name)
	pageWithNext := func(records string) string {
		return `{"results":[` + records + `],"next":"https://untrusted.payloads.net/` + testKey + `"}`
	}
	lastPage := func(records string) string { return `{"results":[` + records + `],"next":null}` }
	checks := []struct {
		name  string
		pages []string
		id    string
		fail  bool
	}{
		{"exact across pages", []string{pageWithNext(nonmatching), lastPage(matching)}, testID, false},
		{"absent despite similar title", []string{lastPage(nonmatching)}, "", false},
		{"empty collection", []string{lastPage("")}, "", false},
		{"multiple distinct pulses", []string{pageWithNext(matching), lastPage(otherMatch)}, "", true},
		{"invalid matching ID", []string{lastPage(fmt.Sprintf(`{"name":%q,"id":%q,"public":true}`, name, testKey))}, "", true},
		{"private matching pulse", []string{lastPage(fmt.Sprintf(`{"name":%q,"id":%q,"public":false}`, name, testID))}, "", true},
		{"page limit after matching", []string{pageWithNext(matching), pageWithNext(nonmatching), pageWithNext(nonmatching), pageWithNext(nonmatching)}, "", true},
		{"candidate limit", []string{lastPage(strings.TrimSuffix(strings.Repeat(nonmatching+",", maxFindCandidates+1), ","))}, "", true},
		{"response limit", []string{lastPage(matching) + strings.Repeat(" ", maxListResponse)}, "", true},
		{"missing results", []string{`{"next":null}`}, "", true},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(testKey)
			calls := 0
			c.http.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				q := r.URL.Query()
				if r.Method != http.MethodGet || r.URL.Scheme+"://"+r.URL.Host+r.URL.Path != baseURL+myPulsesPath ||
					r.Header.Get("X-OTX-API-KEY") != testKey || q.Get("q") != `name:"`+name+`"` || q.Get("page") != strconv.Itoa(calls) || calls > len(tc.pages) {
					t.Fatal("lookup did not stay in the authenticated bounded owner feed")
				}
				return testResponse(http.StatusOK, tc.pages[calls-1]), nil
			})
			id, err := c.Find(context.Background(), name)
			if id != tc.id || (err != nil) != tc.fail || (err != nil && (errors.Is(err, ErrRejected) || strings.Contains(err.Error(), testKey))) || calls != len(tc.pages) {
				t.Fatalf("Find = %q, %v; calls = %d", id, err, calls)
			}
		})
	}
}
