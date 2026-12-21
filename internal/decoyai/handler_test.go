package decoyai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testHex = strings.Repeat("a1", 32)
var testKey = "sl-decoy-" + testHex

const sensor, decoy = "test sensor", "mock gateway"

type receipt struct {
	digest             [32]byte
	sensor, decoy      string
	observed, received time.Time
}

type saver func(context.Context, [32]byte, string, string, time.Time, time.Time) error

func setup(t *testing.T, save saver) *handler {
	t.Helper()
	h, err := NewHandler(testKey, sensor, decoy, save)
	if err != nil {
		t.Fatal(err)
	}
	receiver := h.(*handler)
	receiver.now = func() time.Time { return time.Date(2026, 5, 2, 4, 15, 40, 0, time.UTC) }
	return receiver
}

func recorder(rows *[]receipt) saver {
	return func(_ context.Context, d [32]byte, s, l string, o, r time.Time) error {
		*rows = append(*rows, receipt{d, s, l, o, r})
		return nil
	}
}

func req(h http.Handler, method, path, key, body string, extra http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, vals := range extra {
		for _, v := range vals {
			r.Header.Add(k, v)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestKeyAndLabelPolicy(t *testing.T) {
	for _, c := range [][3]string{
		{"", sensor, decoy}, {"sk-" + testHex, sensor, decoy}, {"sl-decoy-" + strings.ToUpper(testHex), sensor, decoy},
		{testKey + " ", sensor, decoy}, {testKey, sensor, "unsuitable/path"}, {testKey, testKey, decoy}, {testKey, sensor, testHex},
		{testKey, sensor, strings.ToUpper(testHex)}, {testKey, "", decoy},
	} {
		if _, err := NewHandler(c[0], c[1], c[2], recorder(nil)); err == nil {
			t.Fatal("accepted unsafe configuration")
		}
	}
	if _, err := NewHandler(testKey, sensor, decoy, nil); err == nil {
		t.Fatal("accepted nil persistence")
	}
}

func TestConfiguredKeyOnlyStaticResponsesAndBoundedReceipts(t *testing.T) {
	var rows []receipt
	h := setup(t, recorder(&rows))
	first := time.Date(2026, 5, 2, 4, 15, 40, 0, time.UTC)
	now := first
	h.now = func() time.Time { return now }
	call := func(method, path, body string) {
		t.Helper()
		w := req(h, method, path, testKey, body, nil)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !json.Valid(w.Body.Bytes()) || !strings.Contains(w.Body.String(), "sl-decoy") || strings.Contains(w.Body.String(), "private-prompt") || strings.Contains(w.Body.String(), testKey) {
			t.Fatalf("unexpected response status %d", w.Code)
		}
	}
	call("POST", "/v1/chat/completions", `{"model":"anything","messages":[{"role":"user","content":"private-prompt"}],"tools":[{}]}`)
	now = first.Add(12 * time.Second)
	call("GET", "/v1/models", "")
	if len(rows) != 1 || rows[0].sensor != sensor || rows[0].decoy != decoy || rows[0].observed != first || rows[0].received != first || rows[0].digest == [32]byte{} {
		t.Fatal("expected only one configured-key receipt with local labels/times")
	}
	now = first.Add(time.Minute)
	call("GET", "/v1/models", "")
	if len(rows) != 2 || rows[0].digest == rows[1].digest {
		t.Fatal("separate minute collapsed")
	}
	restarted := setup(t, recorder(&rows))
	restarted.now = func() time.Time { return first.Add(time.Second) }
	if req(restarted, "GET", "/v1/models", testKey, "", nil).Code != 200 || len(rows) != 3 || rows[0].digest != rows[2].digest {
		t.Fatal("durable digest changed on restart")
	}
}

func TestNoReceiptForUnmatchedOrMalformedRequests(t *testing.T) {
	var rows []receipt
	h := setup(t, recorder(&rows))
	for _, c := range []struct {
		method, path, key, body string
		extra                   http.Header
		want                    int
	}{
		{"GET", "/v1/models", "", "", nil, 401},
		{"GET", "/v1/models", "sl-decoy-" + strings.Repeat("f1", 32), "", nil, 401},
		{"GET", "/v1/models", testKey, "", http.Header{"Authorization": {"Bearer " + testKey}}, 401},
		{"GET", "/v1/models", testKey, "x", nil, 400},
		{"POST", "/v1/models", testKey, "{}", nil, 405},
		{"GET", "/v1/models?", testKey, "", nil, 404},
		{"GET", "/v1/%6dodels", testKey, "", nil, 404},
		{"GET", "/admin", testKey, "", nil, 404},
		{"GET", "/v1/models", testKey, "", http.Header{"Origin": {"https://invalid.example"}}, 403},
		{"POST", "/v1/chat/completions", testKey, `not-json`, nil, 400},
		{"POST", "/v1/chat/completions", testKey, `[]`, nil, 400},
		{"POST", "/v1/chat/completions", testKey, `{}`, http.Header{"Content-Encoding": {"gzip"}}, 415},
		{"POST", "/v1/chat/completions", testKey, strings.Repeat("x", 65537), nil, 413},
	} {
		w := req(h, c.method, c.path, c.key, c.body, c.extra)
		if w.Code != c.want || len(rows) != 0 || strings.Contains(w.Body.String(), testKey) {
			t.Errorf("%s %s: got %d want %d, %d receipts", c.method, c.path, w.Code, c.want, len(rows))
		}
	}
}

func TestPersistenceFailureRetriesSameMinuteWithoutDisclosure(t *testing.T) {
	n := 0
	h := setup(t, func(context.Context, [32]byte, string, string, time.Time, time.Time) error {
		n++
		if n == 1 {
			return errors.New("sensitive-backend-error")
		}
		return nil
	})
	w := req(h, "GET", "/v1/models", testKey, "", nil)
	if w.Code != 503 || strings.Contains(w.Body.String(), "sensitive-backend-error") {
		t.Fatal("did not fail closed")
	}
	if req(h, "GET", "/v1/models", testKey, "", nil).Code != 200 || n != 2 {
		t.Fatal("did not retry")
	}
}

func TestChunkedBodyLimitAndOnlyFirstSuccessfulWrite(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	writes := 0
	h := setup(t, func(context.Context, [32]byte, string, string, time.Time, time.Time) error {
		writes++
		close(entered)
		<-release
		return nil
	})
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(strings.Repeat(" ", (64<<10)+1)))
	r.ContentLength = -1
	r.TransferEncoding = []string{"chunked"}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+testKey)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatalf("oversized chunked body: %d", w.Code)
	}

	status := make(chan int, 1)
	go func() { status <- req(h, "GET", "/v1/models", testKey, "", nil).Code }()
	<-entered
	code := req(h, "GET", "/v1/models", testKey, "", nil).Code
	close(release)
	if code != 503 || <-status != 200 {
		t.Fatal("receiver waited for, or acknowledged, ambiguous write")
	}
	if req(h, "GET", "/v1/models", testKey, "", nil).Code != 200 || writes != 1 {
		t.Fatal("cached observation wrote again")
	}
}
