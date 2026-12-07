package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestResearchSensorEvidenceFollowsMaintenanceRetention(t *testing.T) {
	st := newTestStore(t, "research-sensor-retention.db")
	ctx := context.Background()
	now := time.Now().UTC()
	old := ResearchSensorObservation{
		TS: now.AddDate(0, 0, -5), SessionID: "old", SrcIP: "192.0.2.5",
		Transfer: ResearchTransferObservation{Protocol: "sftp", Outcome: "quota"},
	}
	fresh := ResearchSensorObservation{
		TS: now.Add(-time.Hour), SessionID: "fresh", SrcIP: "192.0.2.5",
		Transfer: ResearchTransferObservation{Protocol: "sftp", Outcome: "closed_unknown"},
	}
	if err := st.RecordResearchSensorObservations(ctx, []ResearchSensorObservation{old, fresh}); err != nil {
		t.Fatal(err)
	}
	if err := st.MaintenancePurgeContext(ctx, 2); err != nil {
		t.Fatal(err)
	}
	for sid, want := range map[string]int{"old": 0, "fresh": 1} {
		archive, err := st.ResearchSessionArchive(ctx, sid, 20)
		if err != nil || archive.TotalTransferObservations != want {
			t.Fatalf("%s archive: %+v (%v), want %d observations", sid, archive, err, want)
		}
	}
}

func TestResearchSensorEvidenceCanceledBatchNotRecorded(t *testing.T) {
	st := newTestStore(t, "research-sensor-cancel.db")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	observation := ResearchSensorObservation{
		TS: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), SessionID: "cancelled", SrcIP: "192.0.2.5",
		Transfer: ResearchTransferObservation{Protocol: "sftp", Outcome: "quota"},
	}
	if err := st.RecordResearchSensorObservations(ctx, []ResearchSensorObservation{observation}); !errors.Is(err, context.Canceled) {
		t.Fatalf("record after cancellation: %v", err)
	}
	archive, err := st.ResearchSessionArchive(context.Background(), "cancelled", 20)
	if err != nil || archive.TotalTransferObservations != 0 {
		t.Fatalf("canceled write reached archive: %+v, %v", archive, err)
	}
}
