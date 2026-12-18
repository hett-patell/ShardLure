package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestRecentCommandsLabelNonText(t *testing.T) {
	s, st := hasshTestServer(t)
	cases := []struct {
		input string
		bad   bool
	}{
		{"uname -a", false},
		{"printf '日本語\tλ'\necho done", false},
		{"before\x00after", true},
		{"before\ufffdafter", true},
		{"before\x1bafter", true},
	}
	for i, tc := range cases {
		err := st.InsertEvent(&models.Event{TS: time.Now().Add(time.Duration(i) * time.Second), Source: models.SourceCowrie, Kind: models.KindCommand, ActorID: "cowrie:192.0.2.10", SessionID: "example", SrcIP: "192.0.2.10", Command: tc.input})
		if err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/intel", nil))
	var resp struct{ RecentCommands []commandRow }
	if err := json.Unmarshal(w.Body.Bytes(), &resp); w.Code != http.StatusOK || err != nil || len(resp.RecentCommands) != len(cases) {
		t.Fatalf("recent command response: HTTP %d, %d rows, decode error %v", w.Code, len(resp.RecentCommands), err)
	}
	original, err := st.RecentCommands(len(cases))
	if err != nil || len(original) != len(cases) {
		t.Fatalf("evidence read: %d rows, %v", len(original), err)
	}
	for i, row := range resp.RecentCommands {
		tc := cases[len(cases)-1-i]
		want := tc.input
		if tc.bad {
			want = "Non-text shell input"
		}
		if row.Command != want || row.NonText != tc.bad || row.Session != "example" || original[i].Command != tc.input {
			t.Errorf("input %q: recent row %+v, stored %q", tc.input, row, original[i].Command)
		}
	}
}

// The overview and its tooltips are a text summary. The deliberate detail
// view still returns the actual observation; neither projection changes storage.
func TestActorListLabelsNonTextWithoutChangingDetail(t *testing.T) {
	s, st := hasshTestServer(t)
	now := time.Now().UTC()
	const id, ip = "cowrie:127.0.0.8", "127.0.0.8"
	if err := st.UpsertActor(&models.Actor{ID: id, PrimaryIP: ip, Source: models.SourceCowrie, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct{ input, summary string }{
		{"echo 日語\tλ", "echo 日語\tλ"},
		{"before\x00after", "Non-text shell input"},
	} {
		if err := st.InsertEvent(&models.Event{TS: now.Add(time.Duration(i) * time.Second), Source: models.SourceCowrie, Kind: models.KindCommand, ActorID: id, SessionID: "local", SrcIP: ip, Command: tc.input}); err != nil {
			t.Fatal(err)
		}
		response := func(path string, v any) {
			t.Helper()
			w := httptest.NewRecorder()
			s.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("%s returned HTTP %d", path, w.Code)
			}
			if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
				t.Fatal(err)
			}
		}
		var list struct{ Actors []intelActorRow }
		response("/api/intel", &list)
		if len(list.Actors) != 1 || list.Actors[0].LastCommand != tc.summary {
			t.Fatalf("actor summary should contain %q", tc.summary)
		}
		var detail actorDetailResponse
		response("/api/actor?id="+id, &detail)
		if detail.Actor.LastCommand != tc.input || len(detail.Commands) == 0 || detail.Commands[0].Command != tc.input {
			t.Fatal("actor detail changed the observed input")
		}
	}
}
