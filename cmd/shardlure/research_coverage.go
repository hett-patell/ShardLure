package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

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
	st         *store.Store
	m          *observability.Monitor
	epoch      string
	recorderID string
	cowriePath string

	observations chan store.ResearchCoverageSample
	// Journal evidence must change; repeatedly promoting a stale LastSuccess
	// would turn one old read into an apparently continuous bracket.
	journalSuccess     uint64
	journalLastSuccess time.Time

	lastPrune    time.Time
	lastErrorAt  time.Time
	lastErrorMsg string
}

func newResearchCoverageRecorder(st *store.Store, m *observability.Monitor, cowriePath string) *researchCoverageRecorder {
	return &researchCoverageRecorder{
		st: st, m: m, epoch: store.ResearchDeploymentMeta().Epoch, cowriePath: cowriePath,
		observations: make(chan store.ResearchCoverageSample, 8),
		// A boot fence, not a sensor identity. A same-epoch quick restart in
		// one bucket is then recorded as a restart instead of being merged
		// into one apparently continuous bracket.
		recorderID: fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid()),
	}
}

// observeCowrie is called by the live Cowrie worker with the exact ingest
// result. Capture polling is deliberately not part of this signal.
func (r *researchCoverageRecorder) observeCowrie(ctx context.Context, err error, skipped int) {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return
	}
	sample := store.ResearchCoverageSample{
		At: time.Now().UTC(), Source: models.SourceCowrie, Epoch: r.epoch, Recorder: r.recorderID,
		OK: err == nil, Skipped: skipped,
	}
	if err == nil {
		if r.cowriePath == "" {
			return // no configured log: collector-observed coverage is unknown
		}
		if _, statErr := os.Stat(r.cowriePath); statErr != nil {
			// The incremental reader treats a missing file as an empty success,
			// so the existence check is the real read bracket.
			sample.OK = false
			sample.Skipped = 0
		}
	}
	select {
	case r.observations <- sample:
	default:
		// The recorder is behind; a dropped observation leaves the bucket
		// incomplete (unknown), never a false healthy sample.
	}
}

// Run processes explicit Cowrie observations and samples journal follower
// progress until ctx ends.
func (r *researchCoverageRecorder) Run(ctx context.Context) {
	ticker := time.NewTicker(researchCoverageSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case sample := <-r.observations:
			if err := r.persist(ctx, []store.ResearchCoverageSample{sample}); err != nil && ctx.Err() == nil {
				r.logError(err)
			}
		case <-ticker.C:
			samples, err := r.journalSamples()
			if err == nil && len(samples) > 0 {
				err = r.persist(ctx, samples)
			}
			if err != nil && ctx.Err() == nil {
				r.logError(err)
			}
		}
	}
}

func (r *researchCoverageRecorder) journalSamples() ([]store.ResearchCoverageSample, error) {
	now := time.Now().UTC()
	snap := r.m.Snapshot()
	state := snap.Workers[observability.JournalTail]
	if !state.Enabled {
		return nil, nil
	}
	sample := store.ResearchCoverageSample{At: now, Source: models.SourceJournal, Epoch: r.epoch, Recorder: r.recorderID}
	if state.Failure != observability.FailureNone {
		sample.OK = false
		return []store.ResearchCoverageSample{sample}, nil
	}
	if !state.Running {
		return nil, nil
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
		return []store.ResearchCoverageSample{sample}, nil
	}
	return nil, nil
}

func (r *researchCoverageRecorder) persist(ctx context.Context, samples []store.ResearchCoverageSample) error {
	if len(samples) > 0 {
		if err := r.st.RecordResearchCoverage(ctx, samples); err != nil {
			return err
		}
	}
	return r.prune(ctx, time.Now().UTC())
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
