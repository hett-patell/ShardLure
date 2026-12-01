package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/observability"
	"github.com/networkshard/shardlure/internal/store"
)

func TestResearchCoverageRecorderUsesExactCowrieEvidence(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "recorder.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	m := observability.New(time.Now, 0)
	path := filepath.Join(t.TempDir(), "cowrie.json")
	r := newResearchCoverageRecorder(st, m, path)
	ctx := context.Background()

	// A successful ingest result for a missing log is not a healthy read.
	r.observeCowrie(ctx, nil, 4)
	if sample := <-r.observations; sample.OK {
		t.Fatalf("missing log sample = %+v", sample)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.observeCowrie(ctx, nil, 4)
	sample := <-r.observations
	if !sample.OK || sample.Skipped != 4 {
		t.Fatalf("existing log sample = %+v", sample)
	}
	r.observeCowrie(ctx, errors.New("read failed"), 0)
	if sample := <-r.observations; sample.OK {
		t.Fatalf("ingest failure sample = %+v", sample)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	r.observeCowrie(canceled, nil, 0)
	select {
	case sample := <-r.observations:
		t.Fatalf("shutdown cancellation recorded a sample: %+v", sample)
	default:
	}
}

func TestResearchCoverageRecorderDoesNotPromoteStaleJournalSuccess(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "journal-recorder.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	m := observability.New(time.Now, 0)
	r := newResearchCoverageRecorder(st, m, "")
	first := time.Now().Add(-time.Minute).UTC()
	if err := m.SetWorker(observability.JournalTail, observability.WorkerState{
		Enabled: true, Running: true, LastSuccess: first,
	}); err != nil {
		t.Fatal(err)
	}
	samples, err := r.journalSamples()
	if err != nil || len(samples) != 1 || !samples[0].OK {
		t.Fatalf("first journal sample = %+v, %v", samples, err)
	}
	if samples, err := r.journalSamples(); err != nil || len(samples) != 0 {
		t.Fatalf("stale success produced %+v, %v", samples, err)
	}
	if err := m.SetWorker(observability.JournalTail, observability.WorkerState{
		Enabled: true, Running: true, LastSuccess: first.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if samples, err := r.journalSamples(); err != nil || len(samples) != 1 {
		t.Fatalf("new success produced %+v, %v", samples, err)
	}
}
