package canary

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const token = "0123456789abcdefghijklmno"
const sensor = "Lab 01"
const decoy = "Test-runbook.txt"
const layout = "2006-01-02 15:04:05 (UTC)"

type record struct {
	key              [32]byte
	sensor, decoy    string
	trigger, receipt time.Time
}

func testReceiver(t *testing.T, id string, fail bool) (http.Handler, *[]record) {
	t.Helper()
	var rows []record
	h, err := NewHandler(secret, id, sensor, decoy, func(ctx context.Context, k [32]byte, s, d string, a, b time.Time) error {
		if fail {
			return errors.New("private database details")
		}
		rows = append(rows, record{k, s, d, a, b})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, &rows
}
func payload(id string, at time.Time) string {
	return fmt.Sprintf(`{"channel":"HTTP","token_type":"web","token":%q,"time":%q,"src_ip":"192.0.2.10","manage_url":"https://private.invalid/manage?auth=SECRET","memo":"ignored","additional_data":{"useragent":"ignored"}}`, id, at.UTC().Format(layout))
}
func post(h http.Handler, path, body string, extras ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	for i := 0; i < len(extras); i += 2 {
		r.Header.Set(extras[i], extras[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestCanonicalHTTPWebhook(t *testing.T) {
	h, rows := testReceiver(t, token, false)
	at := time.Now().UTC().Truncate(time.Second)
	for _, body := range []string{payload(token, at), strings.Replace(payload(token, at), "192.0.2.10", "192.0.2.12", 1), payload(token, at.Add(time.Second))} {
		w := post(h, "/canary/"+secret, body)
		if w.Code != 200 || w.Body.Len() != 0 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	}
	if len(*rows) != 3 {
		t.Fatalf("got %d saves", len(*rows))
	}
	a, b, c := (*rows)[0], (*rows)[1], (*rows)[2]
	if a.key == ([32]byte{}) || a.key != b.key || a.key == c.key || a.sensor != sensor || a.decoy != decoy || !a.trigger.Equal(at) || a.trigger.Location() != time.UTC || a.receipt.Before(at) || a.receipt.Location() != time.UTC {
		t.Fatal("invalid sanitized record or redelivery key")
	}
}
func TestValidationNeverPersists(t *testing.T) {
	for _, id := range []string{"", token} {
		h, rows := testReceiver(t, id, false)
		if w := post(h, "/canary/"+secret, payload("a+test+token", time.Now())); w.Code != 200 || len(*rows) != 0 {
			t.Fatalf("validation status %d, saves %d", w.Code, len(*rows))
		}
		if id == "" {
			if w := post(h, "/canary/"+secret, payload(token, time.Now())); w.Code < 400 || len(*rows) != 0 {
				t.Fatal("bootstrap accepted real token")
			}
		}
	}
}
func TestClosedByDefault(t *testing.T) {

	okSave := func(context.Context, [32]byte, string, string, time.Time, time.Time) error { return nil }
	for _, config := range [][4]string{{"", token, sensor, decoy}, {strings.ToUpper(secret), token, sensor, decoy}, {secret, "a+test+token", sensor, decoy}, {secret, "https://invalid.example/token", sensor, decoy}, {secret, token, "bad/name", decoy}, {secret, token, "bad ", decoy}, {secret, token, sensor, ""}, {secret, token, sensor, token}} {
		if h, err := NewHandler(config[0], config[1], config[2], config[3], okSave); err == nil || h != nil {
			t.Errorf("unsafe config accepted")
		}
	}
	if h, err := NewHandler(secret, token, sensor, decoy, nil); err == nil || h != nil {
		t.Fatal("missing save")
	}
}
func TestInvalidWebhooks(t *testing.T) {
	h, rows := testReceiver(t, token, false)
	now := time.Now()
	good := payload(token, now)
	tests := map[string]string{
		"wrong token": payload("1111111111111111111111111", now), "wrong type": strings.Replace(good, `"web"`, `"dns"`, 1), "wrong channel": strings.Replace(good, `"HTTP"`, `"DNS"`, 1),
		"past": payload(token, now.Add(-31*24*time.Hour)), "future": payload(token, now.Add(10*time.Minute)), "invalid time": strings.Replace(good, now.UTC().Format(layout), "localtime", 1),
		"duplicate": strings.Replace(good, `"channel":`, `"channel":"HTTP","channel":`, 1), "special case": strings.Replace(good, `"channel":`, `"CHANNEL":"DNS","channel":`, 1),
		"trailing": good + " {}", "not object": "[]", "wrong json type": strings.Replace(good, `"HTTP"`, "null", 1), "missing": "{}", "oversize": strings.Repeat(" ", 1<<17) + good}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			w := post(h, "/canary/"+secret, body)
			if w.Code < 400 {
				t.Fatalf("rejected input returned %d", w.Code)
			}
		})
	}
	for _, path := range []string{"/", "/canary", "/canary/" + secret + "/", "/canary/" + secret + "?q=x", "/canary/" + secret + "?", "/canary/%30" + secret[1:], "/canary/" + secret[:63] + "0"} {
		if w := post(h, path, good); w.Code < 400 {
			t.Errorf("unexpected path accepted")
		}
	}
	for _, headers := range [][]string{{"Origin", "https://example.invalid"}, {"Content-Type", "text/plain"}, {"Content-Encoding", "gzip"}} {
		if w := post(h, "/canary/"+secret, good, headers...); w.Code < 400 {
			t.Errorf("unexpected headers accepted")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/canary/"+secret, nil))
	if w.Code < 400 || len(*rows) != 0 {
		t.Fatal("GET or invalid submission recorded")
	}
}
func TestStoreFailureIsGenericAndRetryable(t *testing.T) {
	h, _ := testReceiver(t, token, true)
	w := post(h, "/canary/"+secret, payload(token, time.Now()))
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), secret) {
		t.Fatal("incorrect failure response")
	}
}
