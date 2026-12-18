package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/ingest/cowrie"
	"github.com/networkshard/shardlure/internal/observability"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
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

	// The optional recorder samples the actual result, not capture polling.
	if s, ok := r.cowrieSample(ctx, &cowrie.Result{}, nil); !ok || s.OK {
		t.Fatalf("missing input = %+v, %v", s, ok)
	}
	if s, ok := r.cowrieSample(ctx, &cowrie.Result{LogRead: true, Skipped: 4}, nil); !ok || !s.OK || s.Skipped != 4 {
		t.Fatalf("read = %+v, %v", s, ok)
	}
	if s, ok := r.cowrieSample(ctx, &cowrie.Result{LogRead: true}, errors.New("later parse failed")); !ok || s.OK {
		t.Fatalf("failed read = %+v, %v", s, ok)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, ok := r.cowrieSample(canceled, nil, nil); ok {
		t.Fatal("recorded a shutdown cancellation")
	}
	deadline, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	if s, ok := r.cowrieSample(deadline, &cowrie.Result{LogRead: true}, deadline.Err()); !ok || s.OK {
		t.Fatalf("a poll deadline is a failed observation, not a shutdown: %+v %v", s, ok)
	}
	r.cowriePath = ""
	if _, ok := r.cowrieSample(ctx, nil, nil); ok {
		t.Fatal("recorded an unconfigured source")
	}
}

func TestCowrieReadEvidenceSurvivesPathChanges(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	path := filepath.Join(t.TempDir(), "cowrie.json")
	r := newResearchCoverageRecorder(st, observability.New(time.Now, 0), path)
	ctx := t.Context()
	missing, err := cowrie.IngestFileAppendContext(ctx, st, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if sample, ok := r.cowrieSample(ctx, missing, err); !ok || sample.OK {
		t.Error("newly created path promoted a missing read into coverage")
	}
	for i := 0; i < 2; i++ {
		read, err := cowrie.IngestFileAppendContext(ctx, st, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".moved"); err != nil {
			t.Fatal(err)
		}
		if sample, ok := r.cowrieSample(ctx, read, err); !ok || !sample.OK {
			t.Error("known empty/unchanged log read was lost after rename")
		}
		if err := os.Rename(path+".moved", path); err != nil {
			t.Fatal(err)
		}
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
	if s, ok := r.journalSample(first); !ok || !s.OK {
		t.Fatalf("first journal sample = %+v, %v", s, ok)
	}
	if s, ok := r.journalSample(first.Add(time.Second)); ok {
		t.Fatalf("stale success produced %+v", s)
	}
	if err := m.SetWorker(observability.JournalTail, observability.WorkerState{
		Enabled: true, Running: true, LastSuccess: first.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if s, ok := r.journalSample(first.Add(2 * time.Second)); !ok || !s.OK {
		t.Fatalf("new success = %+v, %v", s, ok)
	}
}

func TestCowrieRecorderBackpressureDropsWholeBracket(t *testing.T) {
	start := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	st, err := store.Open(filepath.Join(t.TempDir(), "saturation.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := start
	r := newResearchCoverageRecorder(st, observability.New(time.Now, 0), "configured.json")
	r.measureFrom = start
	r.now = func() time.Time { return now }
	r.observations = make(chan store.ResearchCoverageBracket, 1)
	ctx := t.Context()
	// Saturate the whole-bracket handoff. Bucket 1 has an actual read
	// failure at :55, after its otherwise sufficient :45 closing edge.
	// No consumer runs during these first two completed brackets.
	for tick := 0; tick <= 180; tick++ {
		now = start.Add(time.Duration(tick) * 5 * time.Second)
		var readErr error
		if tick == 119 {
			readErr = errors.New("source temporarily unavailable")
		}
		r.observeCowrie(ctx, &cowrie.Result{LogRead: true}, readErr)
		if tick == 120 || tick == 180 {
			select {
			case b := <-r.observations:
				if err := r.persist(ctx, b); err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("missing closed bracket")
			}
		}
	}
	points, err := st.ResearchCoverageBetween(ctx, start, start.Add(4*store.ResearchCoverageBucket))
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 2 || !points[0].Bucket.Equal(start) || !points[1].Bucket.Equal(start.Add(2*store.ResearchCoverageBucket)) || !points[0].Complete() || !points[1].Complete() || points[1].Samples != 60 {
		t.Fatalf("only intact preceding and following brackets qualify; got %+v", points)
	}
}

type failingCoverageRecorder struct {
	*store.Store
	failBucket time.Time
}

func (s failingCoverageRecorder) RecordClosedResearchCoverage(ctx context.Context, b store.ResearchCoverageBracket) error {
	if b.Bucket().Equal(s.failBucket) {
		return errors.New("temporary coverage write failure")
	}
	return s.Store.RecordClosedResearchCoverage(ctx, b)
}

func TestCoverageRecorderFailedWriteAndRestartCannotPublishTail(t *testing.T) {
	start := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	st, err := store.Open(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := start
	m := observability.New(time.Now, 0)
	r := newResearchCoverageRecorder(st, m, "configured.json")
	r.now = func() time.Time { return now }
	r.measureFrom = start
	r.st = failingCoverageRecorder{st, start.Add(store.ResearchCoverageBucket)}
	ctx := t.Context()
	var writeErrors int
	for tick := 0; tick < 4*60; tick++ {
		now = start.Add(time.Duration(tick) * 5 * time.Second)
		bFailure := tick == 59 || tick == 119
		var readErr error
		state := observability.WorkerState{Running: true, Enabled: true, LastSuccess: now}
		if bFailure {
			readErr = errors.New("temporary read failure")
			state.Failure = observability.FailureIO
		}
		if err := m.SetWorker(observability.JournalTail, state); err != nil {
			t.Fatal(err)
		}
		if err := r.tickJournal(ctx); err != nil {
			writeErrors++
		}
		r.observeCowrie(ctx, &cowrie.Result{LogRead: true, Skipped: 2}, readErr)
		select {
		case b := <-r.observations:
			if err := r.persist(ctx, b); err != nil {
				writeErrors++
			}
		default:
		}
	}
	// Simulate a restart after the :55 read in the final bucket. The
	// passive recorder must not publish this unclosed, otherwise sufficient
	// bracket on shutdown, or invent full coverage from the next short boot.
	if writeErrors != 2 {
		t.Fatalf("journal/Cowrie failed writes=%d", writeErrors)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	r.Run(canceled)
	boot := newResearchCoverageRecorder(st, m, "configured.json")
	boot.now = r.now
	boot.measureFrom = start.Add(4 * store.ResearchCoverageBucket)
	boot.observeCowrie(ctx, &cowrie.Result{LogRead: true}, nil)
	now = boot.measureFrom
	boot.observeCowrie(ctx, &cowrie.Result{LogRead: true}, nil)
	select {
	case b := <-boot.observations:
		t.Fatalf("restart published prior partial bracket %v", b.Bucket())
	default:
	}
	points, err := st.ResearchCoverageBetween(ctx, start, start.Add(4*store.ResearchCoverageBucket))
	if err != nil || len(points) != 4 {
		t.Fatalf("points=%+v err=%v", points, err)
	}
	for _, p := range points {
		switch {
		case p.Bucket.Equal(start):
			if p.Complete() || p.Failures != 1 || p.Samples != 60 || p.MaxGap != 5*time.Second {
				t.Errorf("late known failure hidden: %+v", p)
			}
		case p.Bucket.Equal(start.Add(2 * store.ResearchCoverageBucket)):
			if !p.Complete() || p.Samples != 60 || p.MaxGap != 5*time.Second {
				t.Errorf("recovered bracket incomplete: %+v", p)
			}
		default:
			t.Fatalf("published failed transaction or open tail: %+v", p)
		}
		if p.Source == models.SourceCowrie && p.Skipped != 120 {
			t.Errorf("lost skipped annotations: %+v", p)
		}
	}
}

func TestClosedResearchBracketKeepsRealGapAtHighCadence(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "rate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	start := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	var b store.ResearchCoverageBracket
	var n int
	for i := 0; i < 3000; i++ {
		if i >= 1000 && i < 1410 {
			continue
		} // explicit >30 s gap
		s := store.ResearchCoverageSample{At: start.Add(time.Duration(i) * 100 * time.Millisecond), Source: models.SourceCowrie, Recorder: "boot", Epoch: "e", OK: true}
		if !b.Observe(s) {
			t.Fatalf("rejected observation %d", i)
		}
		n++
	}
	if err := st.RecordClosedResearchCoverage(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	points, err := st.ResearchCoverageBetween(t.Context(), start, start.Add(store.ResearchCoverageBucket))
	if err != nil || len(points) != 1 || points[0].Complete() || points[0].Samples != n || points[0].MaxGap != 42*time.Second {
		t.Fatalf("aggregate gap/count: %+v %v", points, err)
	}
}

func TestCoverageRecoveryDoesNotReinsertExpiredQueuedBrackets(t *testing.T) {
	rNow := time.Now().UTC().Truncate(store.ResearchCoverageBucket)
	cutoff := rNow.Add(-store.ResearchCoverageRetention)
	st, err := store.Open(filepath.Join(t.TempDir(), "expiry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := newResearchCoverageRecorder(st, observability.New(time.Now, 0), "configured")
	r.now = func() time.Time { return rNow }
	r.lastPrune = rNow // an earlier flush has already pruned this hour
	for _, b := range []time.Time{cutoff.Add(-store.ResearchCoverageBucket), cutoff} {
		var closed store.ResearchCoverageBracket
		closed.Observe(store.ResearchCoverageSample{At: b, Source: models.SourceCowrie, OK: true})
		if err := r.persist(t.Context(), closed); err != nil {
			t.Fatal(err)
		}
	}
	points, err := st.ResearchCoverageBetween(t.Context(), cutoff.Add(-store.ResearchCoverageBucket), cutoff.Add(store.ResearchCoverageBucket))
	if err != nil || len(points) != 1 || !points[0].Bucket.Equal(cutoff) {
		t.Fatalf("reinserted an expired bracket or expired the inclusive cutoff: %+v %v", points, err)
	}
}
