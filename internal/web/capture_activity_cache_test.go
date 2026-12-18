package web

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

func TestActivityPollReusesSummaryButReturnsNewRows(t *testing.T) {
	s := newIntelTestServer(t, nil)
	routes := s.routes()
	if got := requestActivity(t, routes, "quarantine"); got.Summary.Total != 0 || len(got.Rows) != 0 {
		t.Fatalf("expected empty capture history: %+v", got)
	}
	if err := s.st.RecordArtifact(store.Artifact{URL: "https://example.invalid/sample", Status: "failed", Origin: "quarantine_fetch", TS: time.Now().UTC().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	got := requestActivity(t, routes, "quarantine")
	if len(got.Rows) != 1 || got.Summary.Total != 0 {
		t.Fatalf("expected fresh row and reused summary, rows=%d total=%d", len(got.Rows), got.Summary.Total)
	}
}

func TestActivitySummaryCacheExpiresAndDoesNotCacheFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache activitySummaryCache
		var bg handlerDrain
		count := 0
		load := func(ctx context.Context) (store.CaptureSummary, error) {
			count++
			if count == 1 {
				return store.CaptureSummary{}, errors.New("sample unavailable")
			}
			return store.CaptureSummary{Total: count}, nil
		}
		if _, err := cache.get(t.Context(), &bg, load); err == nil {
			t.Fatal("expected load failure")
		}
		a, err := cache.get(t.Context(), &bg, load)
		if err != nil || a.Total != 2 || a.SampledAt == "" {
			t.Fatalf("first sample: %+v, %v", a, err)
		}
		time.Sleep(activitySummaryTTL - time.Millisecond)
		if b, err := cache.get(t.Context(), &bg, load); err != nil || b != a {
			t.Fatalf("unexpired sample changed: %+v, %v", b, err)
		}
		time.Sleep(time.Millisecond)
		if b, err := cache.get(t.Context(), &bg, load); err != nil || b.Total != 3 || b.SampledAt == a.SampledAt {
			t.Fatalf("expired sample unchanged: %+v, %v", b, err)
		}
	})
}

func TestActivitySummaryWaitersCanCancelAndShareFailedRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache activitySummaryCache
		var bg handlerDrain
		sentinel := errors.New("scan interrupted")
		blocked := make(chan struct{})
		calls := atomic.Int32{}
		load := func(ctx context.Context) (store.CaptureSummary, error) {
			calls.Add(1)
			<-blocked
			return store.CaptureSummary{}, sentinel
		}
		result := make(chan error, 3)
		get := func(ctx context.Context) { _, err := cache.get(ctx, &bg, load); result <- err }
		go get(t.Context())
		synctest.Wait()
		go get(t.Context())
		ctx, cancel := context.WithCancel(t.Context())
		go get(ctx)
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter cancellation: %v", err)
		}
		close(blocked)
		for range 2 {
			if err := <-result; !errors.Is(err, sentinel) {
				t.Fatalf("load failure: %v", err)
			}
		}
		if n := calls.Load(); n != 1 {
			t.Fatalf("one cold refresh for overlapping requests; got %d", n)
		}
	})
}

// Switching filters or leaving the initiating browser tab cancels that request,
// not the shared scan another open dashboard is still waiting for.
func TestActivitySummarySurvivesInitiatorCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache activitySummaryCache
		var bg handlerDrain
		var calls atomic.Int32
		finish := make(chan struct{})
		load := func(ctx context.Context) (store.CaptureSummary, error) {
			calls.Add(1)
			select {
			case <-ctx.Done():
				return store.CaptureSummary{}, ctx.Err()
			case <-finish:
				return store.CaptureSummary{Total: 7}, nil
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		first := make(chan error, 1)
		go func() { _, err := cache.get(ctx, &bg, load); first <- err }()
		synctest.Wait()
		second := make(chan error, 1)
		go func() {
			out, err := cache.get(t.Context(), &bg, load)
			if err == nil && out.Total != 7 {
				err = errors.New("incorrect summary")
			}
			second <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("first: %v", err)
		}
		close(finish)
		if err := <-second; err != nil {
			t.Fatalf("independent dashboard lost its shared summary: %v", err)
		}
		if n := calls.Load(); n != 1 {
			t.Fatalf("unexpected duplicate scans: %d", n)
		}
	})
}

func TestActivitySummaryRefreshRespectsDrainAndDeadline(t *testing.T) {
	for _, stop := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var cache activitySummaryCache
			var bg handlerDrain
			load := func(ctx context.Context) (store.CaptureSummary, error) {
				<-ctx.Done()
				return store.CaptureSummary{}, ctx.Err()
			}
			done := make(chan error, 1)
			go func() { _, e := cache.get(t.Context(), &bg, load); done <- e }()
			synctest.Wait()
			want := context.DeadlineExceeded
			if stop {
				bg.stop()
				want = context.Canceled
			}
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("stop=%t: %v, want %v", stop, err, want)
			}
			bg.wait()
			if cache.loading != nil || !cache.expires.IsZero() {
				t.Fatalf("published failed scan on stop=%t", stop)
			}
		})
	}
}
