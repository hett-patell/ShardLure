package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestCoverageSeriesRetryFirstDDLOnSameStore(t *testing.T) {
	for _, tt := range []struct {
		table  string
		record func(*Store, time.Time) error
	}{
		{"research_coverage", func(st *Store, at time.Time) error {
			return st.RecordResearchCoverage(t.Context(), []ResearchCoverageSample{{At: at, Source: models.SourceCowrie, OK: true, Recorder: "runtime"}})
		}},
		{"listener_health", func(st *Store, at time.Time) error {
			return st.RecordListenerHealth(t.Context(), []ListenerHealthSample{{At: at, Port: 22, State: ListenerBindVerified, Recorder: "runtime", Generation: "example"}})
		}},
	} {
		t.Run(tt.table, func(t *testing.T) {
			st := newTestStore(t, "lazy-retry.db")
			at := time.Now().UTC()
			// A conflicting index makes the first CREATE TABLE fail immediately.
			// Removing the fixture frees the name, without reopening the Store.
			if _, err := st.db.Exec("CREATE INDEX " + tt.table + " ON schema_migrations(version)"); err != nil {
				t.Fatal(err)
			}
			if err := tt.record(st, at); err == nil {
				t.Fatal("expected the first schema creation to fail")
			}
			if _, err := st.db.Exec("DROP INDEX " + tt.table); err != nil {
				t.Fatal(err)
			}
			if err := tt.record(st, at); err != nil {
				t.Fatalf("recovered schema, subsequent write still failed: %v", err)
			}
			var n int
			if err := st.db.QueryRow("SELECT COUNT(*) FROM " + tt.table).Scan(&n); err != nil || n != 1 {
				t.Fatalf("rows=%d err=%v", n, err)
			}
		})
	}
}

func TestCoveragePruneCancelsWhileWaitingForWriter(t *testing.T) {
	st := newTestStore(t, "coverage-prune-cancel.db")
	if err := st.ensureResearchCoverage(t.Context()); err != nil {
		t.Fatal(err)
	}
	st.writeMu.Lock()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- st.PruneResearchCoverage(ctx, time.Now()) }()
	select {
	case err := <-result:
		st.writeMu.Unlock()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(time.Second):
		st.writeMu.Unlock()
		<-result
		t.Fatal("optional recorder prune held shutdown waiting for an unrelated writer")
	}
}
