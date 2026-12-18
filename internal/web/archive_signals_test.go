package web

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func TestArchiveSignalsAuthAndProjection(t *testing.T) {
	s, _ := hasshTestServer(t)
	mux := s.routes()
	for _, tc := range []struct {
		token, via, method string
		marker             bool
		status             int
	}{
		{"", "", "GET", false, 403},
		{"operator", "", "GET", false, 401},
		{"operator", "cookie", "GET", false, 403},
		{"operator", "cookie", "GET", true, 200},
		{"operator", "header", "POST", false, 405},
		{"operator", "header", "GET", false, 200},
	} {
		if err := s.keys.Set(settings.KeyDashToken, tc.token); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/api/archive-signals", "/"} {
			req := httptest.NewRequest(tc.method, path, nil)
			if tc.via == "cookie" {
				req.AddCookie(&http.Cookie{Name: dashboardSessionCookie, Value: s.dashboardSessionValue(tc.token)})
			}
			if tc.via == "header" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.marker {
				req.Header.Set(dashboardLookupHeader, "1")
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if path == "/" {
				if tc.method == "GET" && strings.Contains(rec.Body.String(), `id="archive-signals-panel"`) != (tc.via != "" && tc.token != "") {
					t.Errorf("panel %v: %d", tc, rec.Code)
				}
			} else {
				if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("api %v: %d %v", tc, rec.Code, rec.Header())
				}
				if tc.status == 200 && strings.TrimSpace(rec.Body.String()) != `{"signals":[]}` {
					t.Errorf("unexpected empty response %s", rec.Body)
				}
			}
		}
	}
}

func TestArchiveSignalJSONFields(t *testing.T) {
	s, st := hasshTestServer(t)
	if err := s.keys.Set(settings.KeyDashToken, "ops"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("example")))
	add := &models.Event{TS: now, Source: models.SourceCowrie, Kind: models.KindFileUp, SessionID: "do-not-expose", SrcIP: "192.0.2.11", SHA256: hash, Filename: "private", Raw: `{"eventid":"cowrie.session.file_upload","sftp_close_reason":"closed"}`}
	if err := st.InsertEvent(add); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DiscoverFileCaptures(t.Context(), 100); err != nil {
		t.Fatal(err)
	}
	jobs, err := st.ClaimFileCaptures(t.Context(), now, 10, time.Minute)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs=%v err=%v", jobs, err)
	}
	if err := st.CompleteFileCapture(t.Context(), jobs[0], now.Add(time.Second), store.FileCaptureResult{Status: store.FileCaptureArchived, SHA256: hash, SizeBytes: 7, LocalPath: "/private"}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/archive-signals", nil)
	req.Header.Set("Authorization", "Bearer ops")
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	var data struct {
		Signals []map[string]json.RawMessage `json:"signals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &data); rec.Code != 200 || err != nil || len(data.Signals) != 1 {
		t.Fatalf("api: %d %s", rec.Code, rec.Body)
	}
	row := data.Signals[0]
	if len(row) != 5 || string(row["sha256"]) != fmt.Sprintf("%q", hash) || string(row["sizeBytes"]) != "7" || string(row["closedSftp"]) != "true" || string(row["firstHash"]) != "true" || string(row["archivedAt"]) != fmt.Sprintf("%q", now.Add(time.Second).Format(time.RFC3339Nano)) {
		t.Fatalf("projection: %s", rec.Body)
	}
}

func TestArchiveSignalsPanelStates(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	if output, err := exec.CommandContext(t.Context(), node, "testdata/archive-signals.cjs").CombinedOutput(); err != nil {
		t.Fatalf("archive panel: %s: %v", output, err)
	}
}
