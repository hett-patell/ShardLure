package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestResearchUploadDiagnosticsSeparatesWireFromArchiveStates(t *testing.T) {
	s := newTestStore(t, "upload-diagnostics.db")
	ctx := context.Background()
	midnight := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	since, until := midnight.Add(-time.Minute), midnight.Add(time.Minute)
	event := func(at time.Time, kind models.EventKind) int64 {
		t.Helper()
		return researchOutcomeEvent(t, s, at, kind, "shared-session")
	}
	partialJob := event(since, models.KindFileUp)
	archivedJob := event(midnight, models.KindFileUp)
	legacy := event(midnight.Add(time.Nanosecond), models.KindFileUp)
	makeResearchLegacy(t, s, legacy, midnight.Add(time.Nanosecond))
	event(midnight.Add(2*time.Nanosecond), models.KindFileUp) // no job, despite same session
	event(since.Add(-time.Nanosecond), models.KindFileUp)
	event(until, models.KindFileUp)
	event(midnight, models.KindFileDown)
	if _, err := s.db.Exec(`INSERT INTO capture_file_jobs(event_id,state,reason,next_attempt_at,created_at,updated_at)
VALUES (?,'failed','missing_source','','',''), (?,'archived','','','','')`, partialJob, archivedJob); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO capture_discovery_errors(event_id,kind,reason,created_at)
VALUES (?,'file_upload','invalid_metadata','')`, legacy); err != nil {
		t.Fatal(err)
	}
	n, m, zero := int64(19), int64(20), int64(0)
	wire := func(at time.Time, proto, outcome string, declared, received *int64) ResearchSensorObservation {
		return ResearchSensorObservation{TS: at, SessionID: "shared-session", SrcIP: "192.0.2.1",
			Transfer: ResearchTransferObservation{Protocol: proto, Outcome: outcome, DeclaredBytes: declared, ReceivedBytes: received}}
	}
	part := wire(since, "scp", "partial", &m, &n)
	if err := s.RecordResearchSensorObservations(ctx, []ResearchSensorObservation{
		part, part,
		wire(since.Add(-time.Nanosecond), "scp", "length_matched", &m, &m),
		wire(since.Add(time.Second), "scp", "partial", nil, &n),
		wire(midnight, "scp", "length_matched", &m, &m),
		wire(midnight, "sftp", "closed_unknown", nil, &zero),
		wire(midnight.Add(time.Second), "sftp", "quota", nil, &m),
		wire(midnight.Add(time.Second), "sftp", "write_error", nil, nil),
		wire(until, "sftp", "closed_unknown", nil, nil),
		{TS: midnight, SessionID: "shared-session", SrcIP: "192.0.2.1", RequestMode: "sftp"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ResearchUploadDiagnostics(ctx, since, until)
	if err != nil {
		t.Fatal(err)
	}
	want := []ResearchUploadCount{
		{"2026-12-02", "", "archived", "", 1},
		{"2026-12-02", "", "discovery rejected", "invalid_metadata", 1},
		{"2026-12-02", "", "no job", "", 1},
		{"2026-12-02", "scp", "length_matched", "", 1},
		{"2026-12-02", "sftp", "closed_unknown", "", 1},
		{"2026-12-02", "sftp", "quota", "", 1},
		{"2026-12-02", "sftp", "write_error", "", 1},
		{"2026-12-01", "", "failed", "missing_source", 1},
		{"2026-12-01", "scp", "partial", "", 1},
		{"2026-12-01", "scp", "partial_unknown", "", 1},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("diagnostics = %+v, want %+v", got, want)
	}
}
