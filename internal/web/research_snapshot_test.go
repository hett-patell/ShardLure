package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/pkg/models"
)

// Exercise the same export and compare endpoints as the dashboard with inert
// log records. No transfer, listener, or third-party service is needed.
func TestResearchSnapshotClassifiesFileSessions(t *testing.T) {
	const token = "snapshot-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "sensor-local", "epoch-a", "ssh-cowrie", "3.1.8")
	hour := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	recordResearchHour(t, s.st, hour, "epoch-a", "recorder-a")
	recordResearchHour(t, s.st, hour.Add(time.Hour), "epoch-a", "recorder-a")
	const network = `{"eventid":"cowrie.session.file_download","url":"https://fixture.invalid/sample"}`
	const redirect = `{"eventid":"cowrie.session.file_download","message":"Saved redir contents with SHA-256: a","url":"https://fixture.invalid/local","destfile":"/fixture"}`
	const stdin = `{"eventid":"cowrie.session.file_download","message":"Saved stdin contents with SHA-256: a","destfile":""}`
	const failed = `{"eventid":"cowrie.session.file_download.failed","url":"https://fixture.invalid/absent"}`
	event := func(ts time.Time, source models.Source, kind models.EventKind, session, actor, raw string) {
		t.Helper()
		if err := s.st.InsertEvent(&models.Event{TS: ts, Source: source, Kind: kind,
			ActorID: actor, SessionID: session, Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	for i, f := range []struct{ session, raw string }{
		{"s-mixed", redirect}, {"s-mixed", redirect}, {"s-mixed", stdin},
		{"s-other", stdin}, {"s-failed", failed}, {"s-unknown", `{"eventid":`},
		{"s-unknown2", `{"eventid":"cowrie.session.file_download","url":"/fixture"}`},
	} {
		event(hour.Add(time.Duration(i)*time.Second), models.SourceCowrie, models.KindFileDown, f.session, "fixture-actor", f.raw)
	}
	event(hour, models.SourceCowrie, models.KindFileUp, "s-upload", "fixture-actor", "")
	// Unattributed events, other sources and uncovered hours add no sessions.
	event(hour, models.SourceCowrie, models.KindFileDown, "s-no-actor", "", network)
	event(hour, models.SourceCowrie, models.KindFileDown, "", "fixture-actor", network)
	event(hour, models.SourceJournal, models.KindFileDown, "s-other-source", "fixture-actor", network)
	event(hour.Add(-time.Nanosecond), models.SourceCowrie, models.KindFileDown, "s-outside", "fixture-actor", network)
	// First observed network download lands exactly in the next covered hour.
	event(hour.Add(time.Hour), models.SourceCowrie, models.KindFileDown, "s-net", "fixture-actor", network)
	event(hour.Add(time.Hour+time.Second), models.SourceCowrie, models.KindFileDown, "s-net", "fixture-actor", network)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/intel/research/sensor-export?window=24", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export returned %d: %s", rec.Code, rec.Body)
	}
	var doc struct {
		Schema string                       `json:"schema"`
		Hours  []map[string]json.RawMessage `json:"hours"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Hours) != 2 {
		t.Fatalf("covered hours = %d; want 2", len(doc.Hours))
	}
	if doc.Schema != "shardlure.research.sensor/v2" {
		t.Errorf("schema = %q; old file_download counts do not mean network downloads", doc.Schema)
	}
	for name, want := range map[string][2]string{
		"cowrieNetworkDownloads":  {"0", "1"},
		"cowrieDownloadFailures":  {"1", "0"},
		"cowrieRedirects":         {"1", "0"},
		"cowrieStdinWrites":       {"2", "0"},
		"cowrieUnclassifiedFiles": {"2", "0"},
		"cowrieUploads":           {"1", "0"},
	} {
		for i := range doc.Hours {
			if got := string(doc.Hours[i][name]); got != want[i] {
				t.Errorf("%s hour %d = %q, want %s", name, i, got, want[i])
			}
		}
	}
	for _, forbidden := range []string{"cowrieDownloads", "s-mixed", "s-unknown", "fixture-actor", "fixture.invalid", "eventid"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Errorf("export contains %q", forbidden)
		}
	}
	// Import a second sensor with a network download in each hour. Only one
	// hour should overlap with a local network download; none of the locally
	// observed redirects, stdin, failures or unusable evidence can create one.
	for _, h := range doc.Hours {
		for _, field := range []string{"cowrieUploads", "cowrieRedirects", "cowrieStdinWrites", "cowrieDownloadFailures"} {
			h[field] = json.RawMessage("0")
		}
		h["cowrieNetworkDownloads"] = json.RawMessage("1")
	}
	var remote map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &remote); err != nil {
		t.Fatal(err)
	}
	remote["sensorId"] = json.RawMessage(`"sensor-remote"`)
	remote["hours"], _ = json.Marshal(doc.Hours)
	data, _ := json.Marshal(remote)
	comp := postResearchCompare(t, s, token, data, "application/json")
	if comp.Code != http.StatusOK {
		t.Fatalf("v2 comparison returned %d: %s", comp.Code, comp.Body)
	}
	resp := decodeResearch(t, comp)
	overlap := researchTableByTitle(t, resp, "Coarse behavior overlap")
	got := map[string][]string{}
	for _, r := range overlap.Rows {
		got[r.Cells[0]] = r.Cells[1:]
	}
	for k, want := range map[string]string{"network download": "1,2,1", "failed download": "1,0,0", "local redirect": "1,0,0", "local stdin write": "1,0,0"} {
		if v := strings.Join(got[k], ","); v != want {
			t.Errorf("overlap %s = %q; want %q", k, v, want)
		}
	}
	// Unknown file events are exported as data quality, not shared behavior.
	totals := researchTableByTitle(t, resp, "Comparable totals").Rows[0].Cells
	if totals[6] != "1" || totals[7] != "6" {
		t.Errorf("shared and union category-hours = %s, %s; want 1, 6", totals[6], totals[7])
	}
}

func TestResearchSnapshotRejectsLegacyDownloadSemantics(t *testing.T) {
	const token = "snapshot-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "sensor-local", "epoch-a", "ssh-cowrie", "3.1.8")
	// Legacy shape in normal use, including arbitrary JSON property order.
	// The old total cannot be split after export. Re-tagging it is not migration.
	const legacy = `{"hours":[{"start":"2026-12-01T01:00:00Z","cowrieConnected":1,
	"cowrieAccepted":0,"cowrieCommands":0,"cowrieUploads":0,"cowrieDownloads":4,"cowrieTunnels":0}],
	"schema":"shardlure.research.sensor/v1","generatedAt":"2026-12-01T02:00:00Z","sensorId":"sensor-remote",
	"epoch":"epoch-a","profile":"ssh-cowrie","version":"test-build","cowrieVersion":"3.1.8","bucketSeconds":300}`
	rec := postResearchCompare(t, s, token, []byte(legacy), "application/json")
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "v1") ||
		!strings.Contains(rec.Body.String(), "v2") || !strings.Contains(rec.Body.String(), "re-export") {
		t.Fatalf("legacy snapshot should explain the schema mismatch and recovery, got %d: %s", rec.Code, rec.Body)
	}
	if renamed := postResearchCompare(t, s, token, []byte(strings.Replace(legacy, "/v1", "/v2", 1)), "application/json"); renamed.Code != http.StatusBadRequest {
		t.Fatalf("v1 counts with a v2 label returned %d: %s", renamed.Code, renamed.Body)
	}
}

func TestResearchSnapshotRequiresMeasuredV2FileCounts(t *testing.T) {
	const token = "snapshot-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "sensor-local", "epoch-a", "ssh-cowrie", "3.1.8")
	valid := researchTestManifest("sensor-remote", "epoch-a", "ssh-cowrie", "3.1.8", researchManifestHour{Start: "2026-12-01T01:00:00Z"})
	body, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"missing", `"cowrieDownloadFailures":0,`, ""},
		{"null", `"cowrieNetworkDownloads":0`, `"cowrieNetworkDownloads":null`},
		{"negative", `"cowrieRedirects":0`, `"cowrieRedirects":-1`},
		{"overflow bound", `"cowrieUnclassifiedFiles":0`, `"cowrieUnclassifiedFiles":1099511627777`},
		{"string", `"cowrieStdinWrites":0`, `"cowrieStdinWrites":"0"`},
		{"mixed shapes", `"cowrieNetworkDownloads":0`, `"cowrieNetworkDownloads":0,"cowrieDownloads":1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(string(body), tc.from) {
				t.Fatalf("fixture missing %s", tc.from)
			}
			data := strings.Replace(string(body), tc.from, tc.to, 1)
			rec := postResearchCompare(t, s, token, []byte(data), "application/json")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("malformed v2 snapshot returned %d: %s", rec.Code, rec.Body)
			}
		})
	}
}
