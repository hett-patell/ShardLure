package main

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/networkshard/shardlure/internal/hostsvc"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

type listenerHealthSinkFake struct {
	samples   []store.ListenerHealthSample
	pruned    int
	err       error
	uncertain bool
}

func (s *listenerHealthSinkFake) RecordClosedListenerHealth(_ context.Context, groups [][]store.ListenerHealthSample, uncertain bool) error {
	s.uncertain = uncertain
	for _, v := range groups {
		s.samples = append(s.samples, v...)
	}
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
	if len(s.samples) != 0 || s.pruned != 1 {
		t.Fatalf("published an open bucket: %+v; prunes=%d", s.samples, s.pruned)
	}
	r.observe = func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation { return nil }
	if err := r.tick(t.Context(), now.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(s.samples) != 0 {
		t.Fatalf("published an open bucket after outage: %+v", s.samples)
	}
	if err := r.tick(t.Context(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(s.samples) != 2 || s.pruned != 2 || !s.uncertain {
		t.Fatalf("sealed samples=%+v; prunes=%d", s.samples, s.pruned)
	}
	if s.samples[0].Epoch != "epoch-a" || s.samples[0].Recorder != "ingest-boot-a" || s.samples[0].State != store.ListenerBindVerified || s.samples[1].State != store.ListenerBindUnverified {
		t.Fatalf("initial evidence: %+v", s.samples[:2])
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
	if len(s.samples) != 1 || !s.samples[0].At.Equal(start) || len(r.groups) != 0 || s.uncertain || !r.uncertain {
		t.Fatalf("retired listener invented in new UTC day: %+v", s.samples)
	}
}
func TestListenerRecorderRejectsObservationStraddlingBuckets(t *testing.T) {
	start := time.Date(2026, 12, 18, 23, 59, 59, 0, time.UTC)
	s := new(listenerHealthSinkFake)
	r := listenerHealthRecorder{sink: s, now: func() time.Time { return start.Add(2 * time.Second) }, observe: func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
		return []hostsvc.ListenerObservation{{Port: 22, State: hostsvc.BindVerified, Generation: "boot-a"}}
	}}
	if err := r.tick(t.Context(), start); err != nil || len(s.samples) != 0 || len(r.groups) != 0 {
		t.Fatalf("err=%v ambiguous sample=%+v", err, s.samples)
	}
}

func TestListenerRecorderFailedWriteCannotCertifyDamagedBucket(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "write-gap.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	// Abort the last INSERT inside the first closed transaction. The
	// preceding 29 valid ticks must roll back together with this failure.
	if err := st.RecordListenerHealth(t.Context(), []store.ListenerHealthSample{{At: day.Add(-24 * time.Hour), Port: 22, State: store.ListenerBindUnknown, Recorder: "seed", Generation: "unavailable"}}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TRIGGER fail_late BEFORE INSERT ON listener_health WHEN NEW.state=1 BEGIN SELECT RAISE(ABORT,'test write failure'); END"); err != nil {
		t.Fatal(err)
	}
	rec := listenerHealthRecorder{sink: st, epoch: "e", recorder: "collector"}
	state := hostsvc.BindVerified
	rec.observe = func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
		return []hostsvc.ListenerObservation{{Port: 22, State: state, Generation: "unit"}}
	}
	var errorsSeen int
	for tick := 0; tick <= 60; tick++ {
		state = hostsvc.BindVerified
		if tick == 29 {
			state = hostsvc.BindUnbound
		} // after the last otherwise-qualifying edge
		if err := rec.tick(t.Context(), day.Add(time.Duration(5+tick*10)*time.Second)); err != nil {
			errorsSeen++
		}
	}
	if errorsSeen != 1 {
		t.Fatalf("write failures=%d", errorsSeen)
	}
	report, err := st.SevenDayIntelYield(t.Context(), day.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	h := report.Access.ListenerHealth
	if len(h.Ports) != 1 || h.Ports[0].VerifiedBoundBuckets != 1 {
		t.Fatalf("only the following undamaged bracket can certify: %+v", h)
	}
}

func TestListenerRecorderSaturatedAndStartupBracketsStayUnknown(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	sink := new(listenerHealthSinkFake)
	rec := listenerHealthRecorder{sink: sink, recorder: "boot", measureFrom: start.Add(store.ResearchCoverageBucket), observe: func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
		return []hostsvc.ListenerObservation{{Port: 22, State: hostsvc.BindVerified, Generation: "unit"}}
	}}
	for i := range 4 {
		b := start.Add(time.Duration(i) * store.ResearchCoverageBucket)
		stride := 10
		if i == 1 {
			stride = 1
		} // pathological clock/scheduling: exceed the hard bound
		for sec := 0; sec < 300; sec += stride {
			if err := rec.tick(t.Context(), b.Add(time.Duration(sec)*time.Second)); err != nil {
				t.Fatal(err)
			}
			if len(rec.groups) > store.ListenerHealthMaxGroups {
				t.Fatal("unbounded pending sampler groups")
			}
		}
	}
	if len(sink.samples) != 30 {
		t.Fatalf("stored %d samples, want only the following closed healthy bracket", len(sink.samples))
	}
	for _, s := range sink.samples {
		if !s.At.Truncate(store.ResearchCoverageBucket).Equal(start.Add(2 * store.ResearchCoverageBucket)) {
			t.Fatalf("stored startup, oversaturated, or open bracket: %+v", s)
		}
	}
}

func TestListenerRecorderBoundaryUncertaintyReachesClosedReport(t *testing.T) {
	for _, tt := range []struct {
		name                                                  string
		firstChanged                                          int
		endOffset                                             int
		state                                                 hostsvc.BindState
		generation                                            string
		unreadable, removeOne, keepOnlyPrimary, revisitClosed bool
		verified, configuredSecond                            int
	}{
		{name: "stable verified straddle", firstChanged: 295, endOffset: 302, state: hostsvc.BindVerified, verified: 3, configuredSecond: 3},
		{name: "unbound straddle", firstChanged: 295, endOffset: 302, state: hostsvc.BindUnbound, verified: 1, configuredSecond: 3},
		{name: "ownership downgrade straddle", firstChanged: 295, endOffset: 302, state: hostsvc.BindUnverified, verified: 1, configuredSecond: 3},
		{name: "endpoint change straddle", firstChanged: 295, endOffset: 302, state: hostsvc.BindVerified, removeOne: true, verified: 1, configuredSecond: 3},
		{name: "unknown straddle", firstChanged: 295, endOffset: 302, state: hostsvc.BindUnknown, verified: 1, configuredSecond: 3},
		{name: "unreadable straddle", firstChanged: 295, endOffset: 302, unreadable: true, verified: 1, configuredSecond: 3},
		{name: "changed verified invocation", firstChanged: 295, endOffset: 302, state: hostsvc.BindVerified, generation: "next-unit", verified: 1, configuredSecond: 3},
		{name: "unreadable first probe", firstChanged: 305, endOffset: 306, unreadable: true, verified: 2, configuredSecond: 3},
		{name: "unreadable first then removed port", firstChanged: 305, endOffset: 306, unreadable: true, keepOnlyPrimary: true, verified: 2, configuredSecond: 2},
		{name: "new port within opening grace", firstChanged: 305, endOffset: 306, state: hostsvc.BindVerified, removeOne: true, verified: 2, configuredSecond: 3},
		{name: "reverse straddle", firstChanged: 301, endOffset: 299, verified: 1, configuredSecond: 3},
		{name: "revisited closed bucket never reopens", revisitClosed: true, verified: 2, configuredSecond: 3},
		{name: "same bucket reverse", firstChanged: 145, endOffset: 144, state: hostsvc.BindVerified, verified: 2, configuredSecond: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(store.ResearchEpochEnv, "e")
			ctx := t.Context()
			st, err := store.Open(filepath.Join(t.TempDir(), "boundary.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			day := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
			// First make all 3 source brackets comparable so listener health,
			// not missing source data, determines the shared cohort.
			for i := range 3 {
				var source store.ResearchCoverageBracket
				for sec := 0; sec < 300; sec += 5 {
					source.Observe(store.ResearchCoverageSample{At: day.Add(time.Duration(i*300+sec) * time.Second), Source: models.SourceCowrie, OK: true, Epoch: "e", Recorder: "boot"})
				}
				if err := st.RecordClosedResearchCoverage(ctx, source); err != nil {
					t.Fatal(err)
				}
			}
			verified := []hostsvc.ListenerObservation{{Port: 22, State: hostsvc.BindVerified, Generation: "unit-a"}, {Port: 2022, State: hostsvc.BindVerified, Generation: "unit-b"}}
			samples := verified
			finish := day
			r := listenerHealthRecorder{sink: st, epoch: "e", recorder: "boot", now: func() time.Time { return finish }, observe: func(context.Context, hostsvc.ListenerTarget) []hostsvc.ListenerObservation { return samples }}
			tick := func(sec, end int, v []hostsvc.ListenerObservation) {
				t.Helper()
				finish = day.Add(time.Duration(end) * time.Second)
				samples = v
				if err := r.tick(ctx, day.Add(time.Duration(sec)*time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			for sec := 5; sec <= 905; sec += 10 {
				if sec == 305 && tt.firstChanged == 301 {
					tick(301, 299, verified)
				}
				switch {
				case sec == tt.firstChanged && tt.unreadable:
					tick(sec, tt.endOffset, nil)
				case sec == tt.firstChanged:
					v := slices.Clone(verified)
					if tt.removeOne {
						v = v[:1]
					}
					v[0].State = tt.state
					if tt.generation != "" {
						v[0].Generation = tt.generation
					}
					tick(sec, tt.endOffset, v)
				case tt.revisitClosed && sec == 315:
					tick(294, 294, []hostsvc.ListenerObservation{{Port: 2222, State: hostsvc.BindVerified, Generation: "must-not-add"}})
					tick(sec, sec, verified)
				case tt.keepOnlyPrimary && sec >= 300 && sec < 600:
					tick(sec, sec, verified[:1])
				default:
					tick(sec, sec, verified)
				}
			}
			end := day.Add(24 * time.Hour)
			report, err := st.SevenDayIntelYield(ctx, end)
			if err != nil {
				t.Fatal(err)
			}
			h := report.Access.ListenerHealth
			if !h.SeriesAvailable || len(h.Ports) != 2 || h.Ports[0].VerifiedBoundBuckets != tt.verified || h.Ports[0].HealthyBuckets != tt.verified || h.Ports[1].SampledConfiguredBuckets != tt.configuredSecond || h.SharedHealthyBuckets != tt.verified {
				t.Fatalf("closed report = %+v, want %d verified/shared and %d configured for second port", h, tt.verified, tt.configuredSecond)
			}
		})
	}
}

func TestListenerRecorderTimesOutAcrossBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		now := start.Add(285 * time.Second)
		sink := new(listenerHealthSinkFake)
		ready := []hostsvc.ListenerObservation{{Port: 22, State: hostsvc.BindVerified, Generation: "unit"}}
		timedOut := false
		r := listenerHealthRecorder{sink: sink, recorder: "runtime", now: func() time.Time { return now }, observe: func(ctx context.Context, _ hostsvc.ListenerTarget) []hostsvc.ListenerObservation {
			if timedOut {
				<-ctx.Done()
				now = now.Add(5 * time.Second)
			}
			return ready
		}}
		if err := r.tick(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		now = start.Add(297 * time.Second)
		timedOut = true
		if err := r.tick(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if !sink.uncertain || !r.uncertain || len(sink.samples) != 1 || len(r.groups) != 0 {
			t.Fatalf("timeout must fence either side without inventing evidence: persisted=%+v pending=%+v", sink, r.groups)
		}
	})
}
