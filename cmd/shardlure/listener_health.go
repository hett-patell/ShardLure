package main

import (
	"context"
	"log"
	"slices"
	"time"

	"github.com/networkshard/shardlure/internal/config"
	"github.com/networkshard/shardlure/internal/hostsvc"
	"github.com/networkshard/shardlure/internal/store"
)

type listenerHealthSink interface {
	RecordListenerHealth(context.Context, []store.ListenerHealthSample) error
	PruneListenerHealth(context.Context, time.Time) error
}

type listenerHealthRecorder struct {
	sink            listenerHealthSink
	epoch, recorder string
	target          hostsvc.ListenerTarget
	observe         func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation
	now             func() time.Time
	previousAt      time.Time
	previous        []int
	lastPrune       time.Time
}

func newListenerHealthRecorder(st *store.Store, reader *researchCoverageRecorder, cfg config.Config) *listenerHealthRecorder {
	return &listenerHealthRecorder{
		sink: st, now: time.Now, epoch: reader.epoch, recorder: reader.recorderID, observe: hostsvc.ObserveCowrieListeners,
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

	// Attribute a real observation to its completion time, not a ticker's
	// scheduled time. A probe crossing buckets cannot give evidence to either.
	if r.now != nil {
		end := r.now().UTC()
		if end.Before(now) || !end.Truncate(store.ResearchCoverageBucket).Equal(now.Truncate(store.ResearchCoverageBucket)) {
			return nil
		}
		now = end
	}

	next := make([]int, 0, len(result))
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
		next = append(next, o.Port)
		samples = append(samples, store.ListenerHealthSample{At: now, Port: o.Port, State: state, Epoch: r.epoch, Recorder: r.recorder, Generation: o.Generation})
	}
	// A newly unreadable configuration or removed port must break the old
	// bracket, even if it becomes readable again at the very next tick.
	// Never insert a previously configured but now absent port into a new
	// bucket. Retired ports and the new set are separate batches (max 9 each).
	var lost []store.ListenerHealthSample
	for _, p := range r.previous {
		if r.previousAt.Truncate(store.ResearchCoverageBucket).Equal(now.Truncate(store.ResearchCoverageBucket)) && !slices.Contains(next, p) {
			lost = append(lost, store.ListenerHealthSample{At: now, Port: p, State: store.ListenerBindUnknown, Epoch: r.epoch, Recorder: r.recorder, Generation: "unavailable"})
		}
	}
	if len(lost) > 0 {
		if err := r.sink.RecordListenerHealth(ctx, lost); err != nil {
			return err
		}
	}
	if len(samples) > 0 {
		if err := r.sink.RecordListenerHealth(ctx, samples); err != nil {
			return err
		}
	}
	r.previous = next
	r.previousAt = now
	// Prune even with no recognizable configuration on this sampling tick.
	if r.lastPrune.IsZero() || now.Sub(r.lastPrune) >= time.Hour {
		if err := r.sink.PruneListenerHealth(ctx, now.Add(-store.ResearchCoverageRetention)); err != nil {
			return err
		}
		r.lastPrune = now
	}
	return nil
}
