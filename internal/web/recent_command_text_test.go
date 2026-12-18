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
