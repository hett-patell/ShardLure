package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/networkshard/shardlure/internal/ingest/cowrie"
	"github.com/networkshard/shardlure/internal/observability"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

const (
	researchCoverageSampleInterval = 5 * time.Second
	researchCoveragePruneEvery     = time.Hour
	researchCoverageErrorEvery     = 5 * time.Minute
)

// researchCoverageRecorder persists collector-observed source health. Cowrie
// observations come from the exact ingest result, never from the combined
// ingest+capture worker state: a capture error is not a Cowrie source gap. A
// Cowrie bucket is covered only when a scheduled read of an existing configured
// JSON log completed without error; it does NOT claim that the Cowrie listener
// was reachable or accepting connections. Journal observations are follower
// progress (heartbeat or new journal ingestion), not sshd reachability.
type researchCoverageRecorder struct {
	st         coverageSink
	m          *observability.Monitor
	epoch      string
	recorderID string
	cowriePath string

	// One current accumulator per producer. Only closed Cowrie brackets
	// cross goroutines; the ingest worker never waits for SQLite.
	cowrieWindow, journalWindow coverageWindow
	observations                chan store.ResearchCoverageBracket
	measureFrom                 time.Time
	now                         func() time.Time
	// Journal evidence must change; repeatedly promoting a stale LastSuccess
	// would turn one old read into an apparently continuous bracket.
	journalSuccess     uint64
	journalLastSuccess time.Time

	lastPrune    time.Time
	lastErrorAt  time.Time
	lastErrorMsg string
}

type coverageSink interface {
	RecordClosedResearchCoverage(context.Context, store.ResearchCoverageBracket) error
	PruneResearchCoverage(context.Context, time.Time) error
}

type coverageWindow struct {
	bucket  time.Time
	open    store.ResearchCoverageBracket
	invalid bool
}

// The single producer advances its own clock, not the persistence worker's
// ticker. A slow writer therefore cannot seal a bracket ahead of its tail.
func (w *coverageWindow) advance(now time.Time) (store.ResearchCoverageBracket, bool) {
	bucket := now.UTC().Truncate(store.ResearchCoverageBucket)
	if !bucket.After(w.bucket) {
		if bucket.Before(w.bucket) {
			w.invalid = true
		}
		return store.ResearchCoverageBracket{}, false
	}
	closed, publish := w.open, !w.invalid && !w.open.Bucket().IsZero()
	*w = coverageWindow{bucket: bucket}
	return closed, publish
}

func (w *coverageWindow) add(s store.ResearchCoverageSample) {
	if w.invalid || !s.At.UTC().Truncate(store.ResearchCoverageBucket).Equal(w.bucket) || !w.open.Observe(s) {
		w.invalid = true
	}
}

func newResearchCoverageRecorder(st *store.Store, m *observability.Monitor, cowriePath string) *researchCoverageRecorder {
	boot := time.Now().UTC()
	return &researchCoverageRecorder{
		st: st, m: m, epoch: store.ResearchDeploymentMeta().Epoch, cowriePath: cowriePath, now: time.Now,
		observations: make(chan store.ResearchCoverageBracket, 8),
		// On a quick restart the previous process may have lost its final
		// observation. Never certify the bucket containing this process start.
		measureFrom: boot.Truncate(store.ResearchCoverageBucket).Add(store.ResearchCoverageBucket),
		recorderID:  fmt.Sprintf("%d-%d", boot.UnixNano(), os.Getpid()),
	}
}

// cowrieSample uses only the result of the actual ingest attempt. Shutdown
// is not a source failure; expiry of the live worker’s read budget is.
func (r *researchCoverageRecorder) cowrieSample(ctx context.Context, res *cowrie.Result, err error) (store.ResearchCoverageSample, bool) {
	if r.cowriePath == "" || errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return store.ResearchCoverageSample{}, false
	}
	sample := store.ResearchCoverageSample{
		At: r.now().UTC(), Source: models.SourceCowrie, Epoch: r.epoch, Recorder: r.recorderID,
		OK: ctx.Err() == nil && err == nil && res != nil && res.LogRead,
	}
	if res != nil {
		sample.Skipped = res.Skipped
	}
	return sample, true
}

func (r *researchCoverageRecorder) observeCowrie(ctx context.Context, res *cowrie.Result, err error) {
	sample, ok := r.cowrieSample(ctx, res, err)
	if !ok || sample.At.Before(r.measureFrom) {
		return
	}
	if closed, publish := r.cowrieWindow.advance(sample.At); publish {
		select {
		case r.observations <- closed:
		default:
			// Drop this entire closed bucket. No partial prefix has ever
			// been published, even if the database is wedged for many days.
		}
	}
	r.cowrieWindow.add(sample)
}

// Run writes completed brackets. On shutdown the open bucket is deliberately
// not flushed: the final seconds may still contain a failure or a restart.
func (r *researchCoverageRecorder) Run(ctx context.Context) {
	ticker := time.NewTicker(researchCoverageSampleInterval)
	defer ticker.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case closed := <-r.observations:
			err = r.persist(ctx, closed)
		case <-ticker.C:
			err = r.tickJournal(ctx)
		}
		if err != nil && ctx.Err() == nil {
			r.logError(err)
		}
	}
}

func (r *researchCoverageRecorder) tickJournal(ctx context.Context) error {
	now := r.now().UTC()
	if now.Before(r.measureFrom) {
		return nil
	}
	closed, publish := r.journalWindow.advance(now)
	if sample, ok := r.journalSample(now); ok {
		r.journalWindow.add(sample)
	}
	if publish {
		return r.persist(ctx, closed)
	}
	return nil
}

func (r *researchCoverageRecorder) journalSample(now time.Time) (store.ResearchCoverageSample, bool) {
	snap := r.m.Snapshot()
	state := snap.Workers[observability.JournalTail]
	if !state.Enabled {
		return store.ResearchCoverageSample{}, false
	}
	sample := store.ResearchCoverageSample{At: now, Source: models.SourceJournal, Epoch: r.epoch, Recorder: r.recorderID}
	if state.Failure != observability.FailureNone {
		sample.OK = false
		return sample, true
	}
	if !state.Running {
		return store.ResearchCoverageSample{}, false
	}
	read := snap.Ingest[observability.Journal][observability.Success]
	changed := read > r.journalSuccess
	newSuccess := state.LastSuccess.After(r.journalLastSuccess)
	r.journalSuccess = read
	if newSuccess {
		r.journalLastSuccess = state.LastSuccess
	}
	if changed || newSuccess {
		sample.OK = true
		return sample, true
	}
	return store.ResearchCoverageSample{}, false
}

func (r *researchCoverageRecorder) persist(ctx context.Context, closed store.ResearchCoverageBracket) error {
	now := r.now().UTC()
	// A long storage stall can leave old aggregate values in the bounded
	// queue. Never resurrect them after this hour's prune has already run.
	if !closed.Bucket().Before(now.Add(-store.ResearchCoverageRetention).Truncate(store.ResearchCoverageBucket)) {
		if err := r.st.RecordClosedResearchCoverage(ctx, closed); err != nil {
			return err
		}
	}
	return r.prune(ctx, now)
}

func (r *researchCoverageRecorder) prune(ctx context.Context, now time.Time) error {
	if !r.lastPrune.IsZero() && now.Sub(r.lastPrune) < researchCoveragePruneEvery {
		return nil
	}
	if err := r.st.PruneResearchCoverage(ctx, now.Add(-store.ResearchCoverageRetention)); err != nil {
		return err
	}
	r.lastPrune = now
	return nil
}

func (r *researchCoverageRecorder) logError(err error) {
	text := err.Error()
	if text == r.lastErrorMsg && time.Since(r.lastErrorAt) < researchCoverageErrorEvery {
		return
	}
	r.lastErrorMsg = text
	r.lastErrorAt = time.Now()
	log.Printf("research coverage recorder failed: %v", err)
}
