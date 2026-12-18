package web

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// A working recent-events query does not imply that all three summary tiers
// succeeded. Failed reads must not turn non-empty telemetry into a zero snapshot.
func TestDashboardColdSummaryFailureThenRecovery(t *testing.T) {
	s, st := hasshTestServer(t)
	addCowrieEvent(t, st, "sample")
	rename := func(query string) {
		t.Helper()
		if err := st.WithTx(func(tx *sql.Tx) error { _, err := tx.Exec(query); return err }); err != nil {
			t.Fatal(err)
		}
	}
	rename("ALTER TABLE actors RENAME TO actors_parked")
	defer s.bg.wait()
	poll := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleDashboard(w, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
		return w
	}
	if events, err := st.RecentEvents(120); err != nil || len(events) != 1 {
		t.Fatalf("precondition: recent events %d, %v", len(events), err)
	}
	if w := poll(); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "eventCount") || strings.Contains(w.Body.String(), "actors_parked") {
		t.Fatalf("cold summary status %d; want unavailable with no fabricated metrics or schema details", w.Code)
	}
	rename("ALTER TABLE actors_parked RENAME TO actors")
	w := poll()
	var got dashboardResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Summary.EventCount != 1 {
		t.Fatalf("recovered: %d, events %d", w.Code, got.Summary.EventCount)
	}
}

func TestLifetimeTierDoesNotReplaceSessionCountWithFailedRead(t *testing.T) {
	s, st := hasshTestServer(t)
	if err := st.InsertEvent(&models.Event{Source: models.SourceCowrie, Kind: models.KindConnect, TS: time.Now().UTC(), SessionID: "one", SrcIP: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	first, err := s.lifetimeSummaryStatsCached()
	if err != nil || first.Sessions != 1 {
		t.Fatalf("precondition: %#v %v", first, err)
	}
	if err := st.WithTx(func(tx *sql.Tx) error {
		_, err := tx.Exec("ALTER TABLE events RENAME COLUMN session_id TO parked_session_id")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CountSessionsContext(t.Context()); err == nil {
		t.Fatal("missing precondition: session counter still available")
	}
	s.lifetimeStats.expire(lifetimeStatsTTL + time.Second)
	_, _ = s.lifetimeSummaryStatsCached()
	s.bg.wait()
	got, ok := s.lifetimeStats.peek()
	if !ok || got.Sessions != 1 {
		t.Fatalf("failed refresh replaced last-good session count: %+v", got)
	}
}
