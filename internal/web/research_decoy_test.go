package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

func newDecoyTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	s := newIntelTestServer(t, nil)
	return s, s.st
}

func TestResearchDecoysEmptyWindowIsUnknownNotZero(t *testing.T) {
	s, _ := newDecoyTestServer(t)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/intel/research/decoys?window=24", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(resp.Note, "unknown coverage") || !strings.Contains(resp.Note, "never") {
		t.Fatalf("empty note does not disclose unknown coverage: %q", resp.Note)
	}
	if len(resp.Tables) != 2 {
		t.Fatalf("tables = %d, want asset metadata and observation tables", len(resp.Tables))
	}
	assets := resp.Tables[0]
	if assets.Title != "Declared synthetic decoy assets" || len(assets.Rows) != len(store.DecoyAssets()) {
		t.Fatalf("asset table = %+v", assets)
	}
	for _, row := range assets.Rows {
		if len(row.Cells) != len(assets.Columns) {
			t.Fatalf("asset row cells = %d, columns = %d", len(row.Cells), len(assets.Columns))
		}
		if row.Cells[2] != "0" || row.Cells[3] != "0" || row.Cells[4] != "0" {
			t.Fatalf("empty asset row has non-zero counts: %+v", row.Cells)
		}
	}
	if len(resp.Tables[1].Rows) != 0 {
		t.Fatalf("empty observation rows = %d, want 0", len(resp.Tables[1].Rows))
	}
}

func TestResearchDecoysWindowedTypedEvidence(t *testing.T) {
	s, st := newDecoyTestServer(t)
	now := time.Now().UTC()
	inside := now.Add(-30 * time.Minute)
	batch := []store.DecoyObservation{
		{TS: inside, SessionID: "sensor-session-1", SrcIP: "192.0.2.40", AssetID: "opt_app_env", Evidence: store.DecoyEvidenceEmulatedRead},
		{TS: inside.Add(time.Minute), SessionID: "sensor-session-1", SrcIP: "192.0.2.40", AssetID: "opt_app_env", Evidence: store.DecoyEvidenceObservedTransfer},
		{TS: inside.Add(2 * time.Minute), SessionID: "sensor-session-2", SrcIP: "2001:db8::40", AssetID: "root_bash_history", Evidence: store.DecoyEvidenceDenied},
		{TS: now.Add(-2 * time.Hour), SessionID: "old-session", SrcIP: "192.0.2.41", AssetID: "opt_app_env", Evidence: store.DecoyEvidenceEmulatedRead},
	}
	if _, err := st.RecordDecoyObservations(context.Background(), batch); err != nil {
		t.Fatalf("RecordDecoyObservations: %v", err)
	}

	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/intel/research/decoys?window=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(resp.Note, "3 observations from 2 sessions") {
		t.Fatalf("note lacks window counts: %q", resp.Note)
	}
	if !strings.Contains(resp.Note, "reference, not an access") || !strings.Contains(resp.Note, "not that the entire file was received or exfiltrated") {
		t.Fatalf("note lacks evidence-class disclosure: %q", resp.Note)
	}

	assets := resp.Tables[0]
	byID := map[string][]string{}
	for _, row := range assets.Rows {
		byID[row.Cells[0]] = row.Cells
	}
	if got := byID["opt_app_env"]; got == nil || got[2] != "1" || got[4] != "1" {
		t.Fatalf("opt_app_env row = %v", got)
	}
	if got := byID["root_bash_history"]; got == nil || got[3] != "1" {
		t.Fatalf("root_bash_history row = %v", got)
	}

	obs := resp.Tables[1]
	if len(obs.Rows) != 3 {
		t.Fatalf("windowed observation rows = %d, want 3 (old event excluded)", len(obs.Rows))
	}
	if obs.Rows[0].Session != "sensor-session-2" {
		t.Fatalf("newest row session = %q, want sensor-session-2", obs.Rows[0].Session)
	}
	seen := map[string]bool{}
	for _, row := range obs.Rows {
		if len(row.Cells) != len(obs.Columns) {
			t.Fatalf("row cells = %d, columns = %d", len(row.Cells), len(obs.Columns))
		}
		seen[row.Cells[1]+"/"+row.Cells[2]] = true
	}
	for _, want := range []string{"opt_app_env/read", "opt_app_env/transfer", "root_bash_history/denied"} {
		if !seen[want] {
			t.Fatalf("missing typed evidence %q in %v", want, seen)
		}
	}
}
