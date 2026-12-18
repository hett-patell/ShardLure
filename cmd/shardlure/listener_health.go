package main

import (
	"context"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/networkshard/shardlure/internal/config"
	"github.com/networkshard/shardlure/internal/hostsvc"
	"github.com/networkshard/shardlure/internal/store"
)

type listenerHealthSink interface {
	RecordClosedListenerHealth(context.Context, [][]store.ListenerHealthSample, bool) error
	PruneListenerHealth(context.Context, time.Time) error
}

type listenerHealthRecorder struct {
	sink            listenerHealthSink
	epoch, recorder string
	target          hostsvc.ListenerTarget
	observe         func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation
	now             func() time.Time
	previousAt      time.Time
	previous        []hostsvc.ListenerObservation
	lastProbeAt     time.Time
	lastPrune       time.Time
	measureFrom     time.Time
	bucket          time.Time
	groups          [][]store.ListenerHealthSample
	invalid         bool
	uncertain       bool
}

func newListenerHealthRecorder(st *store.Store, reader *researchCoverageRecorder, cfg config.Config) *listenerHealthRecorder {
	return &listenerHealthRecorder{
		sink: st, now: time.Now, measureFrom: reader.measureFrom, epoch: reader.epoch, recorder: reader.recorderID, observe: hostsvc.ObserveCowrieListeners,
		target: hostsvc.ListenerTarget{Unit: cfg.Cowrie.Unit, Home: cfg.Cowrie.Home, Log: reader.cowriePath, Primary: cfg.SSH.HoneypotPort, Admin: cfg.SSH.AdminPort, Dashboard: cfg.Dashboard.Port},
	}
}

func (r *listenerHealthRecorder) Run(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var reported time.Time
	for ctx.Err() == nil {
		now := time.Now().UTC() // never backfill missed scheduler ticks
		if err := r.tick(ctx, now); err != nil && ctx.Err() == nil && (reported.IsZero() || now.Sub(reported) >= 5*time.Minute) {
			log.Print("listener health: could not persist the observation or prune expired coverage")
			reported = now
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *listenerHealthRecorder) tick(ctx context.Context, now time.Time) error {
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	result := r.observe(probe, r.target)
	if probe.Err() != nil {
		result = nil
	}
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}

	end := now
	if r.now != nil {
		end = r.now().UTC()
	}
	var err error
	if end.Before(now) || now.Before(r.lastProbeAt) {
		err = r.markAmbiguous(ctx, now, end)
	} else if listenerBucket(now) != listenerBucket(end) {
		// A stable positive straddle is not a timestamped sample. A negative
		// or changed result, however, is evidence against certifying either
		// side of the boundary, even if the other samples span the edge grace.
		if r.stableStraddle(now, result) {
			err = r.advance(ctx, end)
		} else {
			err = r.markAmbiguous(ctx, now, end)
		}
	} else {
		err = r.recordTick(ctx, end, result)
	}
	for _, stamp := range [...]time.Time{now, end} {
		if stamp.After(r.lastProbeAt) {
			r.lastProbeAt = stamp
		}
	}

	// Prune even with no recognizable configuration on this sampling tick.
	if r.lastPrune.IsZero() || end.Sub(r.lastPrune) >= time.Hour {
		if pruneErr := r.sink.PruneListenerHealth(ctx, end.Add(-store.ResearchCoverageRetention)); pruneErr != nil {
			return errors.Join(err, pruneErr)
		}
		r.lastPrune = end
	}
	return err
}

func listenerBucket(at time.Time) time.Time { return at.UTC().Truncate(store.ResearchCoverageBucket) }

func (r *listenerHealthRecorder) stableStraddle(start time.Time, result []hostsvc.ListenerObservation) bool {
	if len(result) == 0 || len(result) > store.ListenerHealthMaxPorts {
		return false
	}
	for _, o := range result {
		if o.State != hostsvc.BindVerified || o.Generation == "" || o.Generation == "unavailable" {
			return false
		}
	}
	if listenerBucket(r.previousAt) == listenerBucket(start) {
		if len(result) != len(r.previous) {
			return false
		}
		for _, old := range r.previous {
			if !slices.Contains(result, old) {
				return false
			}
		}
	}
	return true
}

func (r *listenerHealthRecorder) markAmbiguous(ctx context.Context, start, end time.Time) error {
	early, late := start, end
	if end.Before(start) {
		early, late = end, start
	}
	// Fence the already open bracket before any flush. On clock reversal
	// also fence the current bracket if the clock jumped behind it; never
	// reopen a bracket that has already been published.
	if !r.bucket.Before(listenerBucket(early)) {
		r.uncertain = true
	}
	err := r.advance(ctx, late)
	r.uncertain = true
	return err
}

func (r *listenerHealthRecorder) recordTick(ctx context.Context, now time.Time, result []hostsvc.ListenerObservation) error {
	// Process the new tick even if committing the whole previous bracket
	// fails; shutdown never commits the still-open tail.
	err := r.advance(ctx, now)
	if now.Before(r.measureFrom) || listenerBucket(now) != r.bucket {
		return err
	}
	if len(result) > store.ListenerHealthMaxPorts {
		r.invalid, r.groups = true, nil
		return err
	}
	if len(result) == 0 {
		r.uncertain = true
		return err
	}
	if listenerBucket(r.previousAt) == r.bucket && !sameListenerPorts(r.previous, result) {
		// This includes adding a port inside the opening grace. Do not
		// extrapolate a newly seen port back to the start of a bracket.
		r.uncertain = true
	}
	samples := make([]store.ListenerHealthSample, 0, len(result))
	for _, o := range result {
		state := store.ListenerBindUnknown
		switch o.State {
		case hostsvc.BindUnbound:
			state = store.ListenerBindUnbound
		case hostsvc.BindUnverified:
			state = store.ListenerBindUnverified
		case hostsvc.BindVerified:
			state = store.ListenerBindVerified
		}
		samples = append(samples, store.ListenerHealthSample{At: now, Port: o.Port, State: state, Epoch: r.epoch, Recorder: r.recorder, Generation: o.Generation})
	}
	r.appendGroup(samples)
	r.previous = slices.Clone(result)
	r.previousAt = now
	return err
}

func sameListenerPorts(before, after []hostsvc.ListenerObservation) bool {
	if len(before) != len(after) {
		return false
	}
	for _, old := range before {
		if !slices.ContainsFunc(after, func(o hostsvc.ListenerObservation) bool { return old.Port == o.Port }) {
			return false
		}
	}
	return true
}

func (r *listenerHealthRecorder) advance(ctx context.Context, now time.Time) error {
	bucket := listenerBucket(now)
	if bucket.Before(r.bucket) {
		r.uncertain = true
		return nil
	}
	if bucket.Equal(r.bucket) {
		return nil
	}
	closed, publish := r.groups, !r.invalid && !r.bucket.Before(now.Add(-store.ResearchCoverageRetention).Truncate(store.ResearchCoverageBucket))
	uncertain := r.uncertain
	r.groups, r.invalid, r.uncertain, r.bucket = nil, false, false, bucket
	if publish && len(closed) > 0 {
		return r.sink.RecordClosedListenerHealth(ctx, closed, uncertain)
	}
	return nil
}

func (r *listenerHealthRecorder) appendGroup(samples []store.ListenerHealthSample) {
	if len(samples) == 0 || r.invalid {
		return
	}
	if len(r.groups) >= store.ListenerHealthMaxGroups {
		r.groups, r.invalid = nil, true
		return
	}
	r.groups = append(r.groups, samples)
}
