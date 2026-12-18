package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/hostsvc"
	"github.com/networkshard/shardlure/internal/store"
)

type listenerHealthSinkFake struct {
	samples []store.ListenerHealthSample
	pruned  int
	err     error
}

func (s *listenerHealthSinkFake) RecordListenerHealth(_ context.Context, v []store.ListenerHealthSample) error {
	s.samples = append(s.samples, v...)
	return s.err
}
func (s *listenerHealthSinkFake) PruneListenerHealth(context.Context, time.Time) error {
	s.pruned++
	return nil
}

func TestListenerRecorderTracksReadProcessAndNeverReusesOldProof(t *testing.T) {
	var s listenerHealthSinkFake
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	r := listenerHealthRecorder{sink: &s, epoch: "epoch-a", recorder: "ingest-boot-a", observe: func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
		return []hostsvc.ListenerObservation{{Port: 22, State: hostsvc.BindVerified, Generation: "boot-a"}, {Port: 2022, State: hostsvc.BindUnverified, Generation: "boot-b"}}
	}}
	if err := r.tick(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if len(s.samples) != 2 || s.samples[0].Epoch != "epoch-a" || s.samples[0].Recorder != "ingest-boot-a" || s.samples[0].State != store.ListenerBindVerified || s.samples[1].State != store.ListenerBindUnverified || s.pruned != 1 {
		t.Fatalf("samples=%+v, prunes=%d", s.samples, s.pruned)
	}
	s.samples = nil
	r.observe = func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation { return nil }
	if err := r.tick(t.Context(), now.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(s.samples) != 2 || s.pruned != 1 {
		t.Fatalf("outage: %+v; prunes=%d", s.samples, s.pruned)
	}
	for _, v := range s.samples {
		if v.State != store.ListenerBindUnknown || v.Generation != "unavailable" {
			t.Fatalf("reused stale proof: %+v", v)
		}
	}
	s.samples = nil
	if err := r.tick(t.Context(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if s.pruned != 2 {
		t.Fatalf("cleanup stopped after loss of configuration: %d", s.pruned)
	}
}

func TestListenerRecorderRejectsObservationAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	s := new(listenerHealthSinkFake)
	r := listenerHealthRecorder{sink: s, observe: func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
		cancel()
		return []hostsvc.ListenerObservation{{Port: 22, State: hostsvc.BindVerified, Generation: "one"}}
	}}
	if err := r.tick(ctx, time.Now()); !errors.Is(err, context.Canceled) || len(s.samples) != 0 || s.pruned != 0 {
		t.Fatalf("err=%v samples=%+v prunes=%d", err, s.samples, s.pruned)
	}
}

func TestListenerRecorderDoesNotInventConfiguredPortAcrossWindowBoundary(t *testing.T) {
	start := time.Date(2026, 12, 18, 23, 59, 50, 0, time.UTC)
	s := new(listenerHealthSinkFake)
	r := listenerHealthRecorder{sink: s, recorder: "same", observe: func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
		return []hostsvc.ListenerObservation{{Port: 2022, State: hostsvc.BindVerified, Generation: "boot-a"}}
	}}
	if err := r.tick(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	s.samples = nil
	r.observe = func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation { return nil }
	if err := r.tick(t.Context(), start.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(s.samples) != 0 {
		t.Fatalf("retired listener invented in new UTC day: %+v", s.samples)
	}
}
func TestListenerRecorderRejectsObservationStraddlingBuckets(t *testing.T) {
	start := time.Date(2026, 12, 18, 23, 59, 59, 0, time.UTC)
	s := new(listenerHealthSinkFake)
	r := listenerHealthRecorder{sink: s, now: func() time.Time { return start.Add(2 * time.Second) }, observe: func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
		return []hostsvc.ListenerObservation{{Port: 22, State: hostsvc.BindVerified, Generation: "boot-a"}}
	}}
	if err := r.tick(t.Context(), start); err != nil || len(s.samples) != 0 {
		t.Fatalf("err=%v ambiguous sample=%+v", err, s.samples)
	}
}
