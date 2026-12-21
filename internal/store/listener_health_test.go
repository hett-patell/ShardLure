package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestListenerHealthAbsentIsExplicitAndReadOnly(t *testing.T) {
	st := newTestStore(t, "listener-health-missing.db")
	end := time.Now().UTC().Truncate(24 * time.Hour)
	got, err := st.SevenDayIntelYield(t.Context(), end)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got.Access)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Health *struct {
			Available bool              `json:"series_available"`
			Ports     []json.RawMessage `json:"ports"`
		} `json:"listener_health"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.Health == nil || out.Health.Available || out.Health.Ports == nil || len(out.Health.Ports) != 0 {
		t.Fatalf("missing series must produce an explicit unavailable object: %s (%v)", b, err)
	}
	var count int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM sqlite_schema WHERE name='listener_health'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("report read created an operational table: count=%d err=%v", count, err)
	}
}

func TestListenerHealthSharedCohortAndUnknown(t *testing.T) {
	st := newTestStore(t, "listener-health-shared.db")
	end := time.Now().UTC().Truncate(24 * time.Hour)
	start := end.AddDate(0, 0, -7)
	ctx := t.Context()
	const recorder = "current-collector"
	// Complete slots: [0] both healthy; [1] visible but unverified second
	// port; [2] verified sockets but mismatched recorder; [3] witnessed
	// restart; [4] both held, but log read failed; [5] one unbound.
	for i := 0; i < 6; i++ {
		for offset := 5; offset <= 285; offset += 20 {
			at := start.Add(time.Duration(i*300+offset) * time.Second)
			logRecorder := recorder
			if i == 2 {
				logRecorder = "other-collector"
			}
			if err := st.RecordResearchCoverage(ctx, []ResearchCoverageSample{{At: at, Source: models.SourceCowrie, OK: i != 4, Epoch: "epoch-a", Recorder: logRecorder}}); err != nil {
				t.Fatal(err)
			}
			second := ListenerBindVerified
			if i == 1 {
				second = ListenerBindUnverified
			}
			if i == 5 {
				second = ListenerBindUnbound
			}
			gen := "service-a"
			if i == 3 && offset > 150 {
				gen = "service-b"
			}
			if err := st.RecordListenerHealth(ctx, []ListenerHealthSample{
				{At: at, Port: 22, State: ListenerBindVerified, Epoch: "epoch-a", Recorder: recorder, Generation: gen},
				{At: at, Port: 2022, State: second, Epoch: "epoch-a", Recorder: recorder, Generation: gen},
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	rec := func(id, raw string, stamp time.Time) {
		aggregateTimeEvent(t, st, stamp.Format(time.RFC3339Nano), true, models.KindConnect, func(e *models.Event) {
			e.SessionID, e.Raw, e.SrcIP = id, raw, "192.0.2.1"
		})
	}
	rec("last-nanosecond", `{"dst_port":22}`, start.Add(300*time.Second-time.Nanosecond))
	rec("outside-next-bucket", `{"dst_port":22}`, start.Add(300*time.Second))
	rec("second-port-unverified", `{"dst_port":2022}`, start.Add(301*time.Second))
	rec("unconfigured-observation", `{"dst_port":3333}`, start.Add(time.Second))
	// Do not borrow an exact port from a different connect record at a later time.
	rec("ambiguous-start", `{}`, start.Add(6*time.Second))
	rec("ambiguous-start", `{"dst_port":22}`, start.Add(302*time.Second))

	rep, err := st.SevenDayIntelYield(ctx, end)
	if err != nil {
		t.Fatal(err)
	}
	h := rep.Access.ListenerHealth
	if !h.SeriesAvailable || h.BucketSeconds != 300 || h.SharedHealthyBuckets != 1 || len(h.Ports) != 2 || rep.Access.ConnectedSessions != 5 {
		t.Fatalf("health or total cohort: %+v, access=%d", h, rep.Access.ConnectedSessions)
	}
	a, b := h.Ports[0], h.Ports[1]
	if a.Port != 22 || a.SampledConfiguredBuckets != 6 || a.VerifiedBoundBuckets != 5 || a.HealthyBuckets != 3 || a.UnknownBuckets != 2011 || a.SharedConnectedSessions == nil || *a.SharedConnectedSessions != 1 {
		t.Fatalf("port 22 coverage or matched UTC sessions: %+v", a)
	}
	if b.Port != 2022 || b.ObservedBoundBuckets != 4 || b.VerifiedBoundBuckets != 3 || b.HealthyBuckets != 1 || b.UnboundBuckets != 1 || b.UnknownBuckets != 2012 || b.SharedConnectedSessions == nil || *b.SharedConnectedSessions != 0 {
		t.Fatalf("port 2022 unknown vs measured zero: %+v", b)
	}
	data, _ := json.Marshal(h)
	for _, secret := range []string{recorder, "other-collector", "service-a", "epoch-a", "192.0.2.1", "last-nanosecond"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("exposed a local identifier")
		}
	}
}

func TestListenerHealthInvalidSampleAndPrune(t *testing.T) {
	st := newTestStore(t, "listener-health-prune.db")
	ctx := t.Context()
	now := time.Now().UTC().Truncate(ResearchCoverageBucket)
	old := ListenerHealthSample{At: now.Add(-2 * ResearchCoverageRetention), Port: 22, State: ListenerBindVerified, Recorder: "collector", Generation: "service"}
	bad := old
	bad.Generation = "unavailable"
	if err := st.RecordListenerHealth(ctx, []ListenerHealthSample{bad}); err == nil {
		t.Fatal("accepted a verified listener without a usable generation")
	}
	if err := st.RecordListenerHealth(ctx, []ListenerHealthSample{old, old}); err == nil {
		t.Fatal("accepted duplicate port from one tick")
	}
	if err := st.RecordListenerHealth(ctx, []ListenerHealthSample{old}); err != nil {
		t.Fatal(err)
	}
	recent := old
	recent.At = now
	if err := st.RecordListenerHealth(ctx, []ListenerHealthSample{recent}); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneListenerHealth(ctx, now.Add(-ResearchCoverageRetention)); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM listener_health").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("retained buckets=%d, err=%v", rows, err)
	}
}
