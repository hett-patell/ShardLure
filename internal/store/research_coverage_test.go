package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func researchFullBucket(start time.Time, source models.Source, epoch, recorder string) []ResearchCoverageSample {
	out := make([]ResearchCoverageSample, 0, 60)
	for i := range 60 {
		out = append(out, ResearchCoverageSample{At: start.Add(time.Duration(i) * 5 * time.Second),
			Source: source, Epoch: epoch, Recorder: recorder, OK: true})
	}
	return out
}

func researchRecordBucket(t *testing.T, st *Store, start time.Time, source models.Source, epoch, recorder string) {
	t.Helper()
	if err := st.RecordResearchCoverage(context.Background(), researchFullBucket(start, source, epoch, recorder)); err != nil {
		t.Fatalf("record full bucket: %v", err)
	}
}

func TestResearchCoverageQuietBucketIsCoveredWithoutEvents(t *testing.T) {
	st := newTestStore(t, "research-coverage-quiet.db")
	t.Setenv(ResearchEpochEnv, "epoch-a")
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	researchRecordBucket(t, st, start, models.SourceCowrie, "epoch-a", "recorder-a")

	covered, err := st.ResearchCoveredCowrie(context.Background(), start, start.Add(ResearchCoverageBucket))
	if err != nil || !covered {
		t.Fatalf("quiet covered bucket = %v, %v; want true", covered, err)
	}
	points, err := st.ResearchCoverageBetween(context.Background(), start, start.Add(ResearchCoverageBucket))
	if err != nil || len(points) != 1 || !points[0].Complete() {
		t.Fatalf("points = %+v, %v", points, err)
	}
	if points[0].Samples != 60 || points[0].Failures != 0 || points[0].Restarts != 0 {
		t.Fatalf("quiet samples = %+v", points[0])
	}
	// No event rows exist; coverage must not depend on volume.
	activity, err := st.ResearchHourActivityBetween(context.Background(), start, start.Add(time.Hour))
	if err != nil || len(activity) != 0 {
		t.Fatalf("quiet activity = %+v, %v; want no synthesized rows", activity, err)
	}
}

func TestResearchCoverageGapAndUnknownRemainDistinct(t *testing.T) {
	st := newTestStore(t, "research-coverage-gap.db")
	t.Setenv(ResearchEpochEnv, "epoch-a")
	start := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	researchRecordBucket(t, st, start, models.SourceCowrie, "epoch-a", "recorder-a")
	bad := researchFullBucket(start.Add(ResearchCoverageBucket), models.SourceCowrie, "epoch-a", "recorder-a")
	bad = append(bad, ResearchCoverageSample{At: start.Add(ResearchCoverageBucket + 150*time.Second),
		Source: models.SourceCowrie, Epoch: "epoch-a", Recorder: "recorder-a", OK: false})
	if err := st.RecordResearchCoverage(context.Background(), bad); err != nil {
		t.Fatal(err)
	}
	covered, err := st.ResearchCoveredCowrie(context.Background(), start, start.Add(2*ResearchCoverageBucket))
	if err != nil || covered {
		t.Fatalf("window with a known failure = %v, %v; want false", covered, err)
	}
	points, err := st.ResearchCoverageBetween(context.Background(), start, start.Add(2*ResearchCoverageBucket))
	if err != nil || len(points) != 2 {
		t.Fatalf("points = %+v, %v", points, err)
	}
	if !points[0].Complete() || points[1].Complete() || points[1].Failures != 1 {
		t.Fatalf("gap point = %+v", points[1])
	}
	unknown := start.Add(2 * ResearchCoverageBucket)
	covered, err = st.ResearchCoveredCowrie(context.Background(), unknown, unknown.Add(ResearchCoverageBucket))
	if err != nil || covered {
		t.Fatalf("empty bucket = %v, %v; want unknown/false", covered, err)
	}
	points, err = st.ResearchCoverageBetween(context.Background(), unknown, unknown.Add(ResearchCoverageBucket))
	if err != nil || len(points) != 0 {
		t.Fatalf("empty bucket points = %+v, %v", points, err)
	}
}

func TestResearchCoverageRestartAndPartialBucketsStayUnknown(t *testing.T) {
	st := newTestStore(t, "research-coverage-restart.db")
	t.Setenv(ResearchEpochEnv, "epoch-a")
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// Late start: the first sample is more than the edge grace into the bucket.
	late := researchFullBucket(start, models.SourceCowrie, "epoch-a", "recorder-a")[12:]
	if err := st.RecordResearchCoverage(context.Background(), late); err != nil {
		t.Fatal(err)
	}
	if covered, err := st.ResearchCoveredCowrie(context.Background(), start, start.Add(ResearchCoverageBucket)); err != nil || covered {
		t.Fatalf("late-start bucket = %v, %v; want unknown", covered, err)
	}

	// A same-epoch quick restart merges brackets by key, so the process fence
	// must make the bucket unknown even though both edges and the gap look fine.
	restart := start.Add(ResearchCoverageBucket)
	researchRecordBucket(t, st, restart, models.SourceCowrie, "epoch-a", "recorder-a")
	if err := st.RecordResearchCoverage(context.Background(), []ResearchCoverageSample{{
		At: restart.Add(2 * time.Minute), Source: models.SourceCowrie, Epoch: "epoch-a", Recorder: "recorder-b", OK: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if covered, err := st.ResearchCoveredCowrie(context.Background(), restart, restart.Add(ResearchCoverageBucket)); err != nil || covered {
		t.Fatalf("restarted bucket = %v, %v; want unknown", covered, err)
	}
	points, err := st.ResearchCoverageBetween(context.Background(), restart, restart.Add(ResearchCoverageBucket))
	if err != nil || len(points) != 1 || points[0].Restarts == 0 {
		t.Fatalf("restart point = %+v, %v", points, err)
	}
}

func TestResearchCoverageEpochBoundaryIsNotComparable(t *testing.T) {
	st := newTestStore(t, "research-coverage-epoch.db")
	start := time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)
	researchRecordBucket(t, st, start, models.SourceCowrie, "epoch-a", "recorder-a")
	second := start.Add(ResearchCoverageBucket)
	researchRecordBucket(t, st, second, models.SourceCowrie, "epoch-b", "recorder-a")

	t.Setenv(ResearchEpochEnv, "")
	if covered, err := st.ResearchCoveredCowrie(context.Background(), start, second.Add(ResearchCoverageBucket)); err != nil || covered {
		t.Fatalf("cross-epoch window = %v, %v; want unknown", covered, err)
	}
	t.Setenv(ResearchEpochEnv, "epoch-b")
	if covered, err := st.ResearchCoveredCowrie(context.Background(), second, second.Add(ResearchCoverageBucket)); err != nil || !covered {
		t.Fatalf("declared epoch-b bucket = %v, %v; want covered", covered, err)
	}
	if covered, err := st.ResearchCoveredCowrie(context.Background(), start, start.Add(ResearchCoverageBucket)); err != nil || covered {
		t.Fatalf("epoch-a bucket under declared epoch-b = %v, %v; want unknown", covered, err)
	}

	// Two complete rows for one bucket under different epochs are ambiguous.
	mixed := second.Add(ResearchCoverageBucket)
	researchRecordBucket(t, st, mixed, models.SourceCowrie, "epoch-a", "recorder-a")
	researchRecordBucket(t, st, mixed, models.SourceCowrie, "epoch-b", "recorder-a")
	t.Setenv(ResearchEpochEnv, "")
	if covered, err := st.ResearchCoveredCowrie(context.Background(), mixed, mixed.Add(ResearchCoverageBucket)); err != nil || covered {
		t.Fatalf("mixed-epoch bucket = %v, %v; want unknown", covered, err)
	}
}

func TestResearchCoverageRejectsUnalignedAndOversizedWindows(t *testing.T) {
	st := newTestStore(t, "research-coverage-window.db")
	start := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	ctx := context.Background()
	if _, err := st.ResearchCoveredCowrie(ctx, start.Add(time.Second), start.Add(ResearchCoverageBucket)); !errors.Is(err, ErrResearchCoverageWindow) {
		t.Fatalf("unaligned window error = %v", err)
	}
	if _, err := st.ResearchCoveredCowrie(ctx, start, start.Add(ResearchCoverageMaxWindow+ResearchCoverageBucket)); !errors.Is(err, ErrResearchCoverageWindow) {
		t.Fatalf("oversized window error = %v", err)
	}
	if _, _, err := st.ResearchCoverageEpoch(ctx, models.Source("other"), start, start.Add(ResearchCoverageBucket)); !errors.Is(err, ErrResearchCoverageSource) {
		t.Fatalf("invalid source error = %v", err)
	}
}

func TestResearchCoveragePruneKeepsRetentionWindow(t *testing.T) {
	st := newTestStore(t, "research-coverage-prune.db")
	start := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	researchRecordBucket(t, st, start, models.SourceJournal, "", "recorder-a")
	if err := st.PruneResearchCoverage(context.Background(), start.Add(ResearchCoverageBucket)); err != nil {
		t.Fatal(err)
	}
	if points, err := st.ResearchCoverageBetween(context.Background(), start, start.Add(ResearchCoverageBucket)); err != nil || len(points) != 0 {
		t.Fatalf("prune left points = %+v, %v", points, err)
	}
}

func TestResearchHourActivityCountsUTCEdgesAndSources(t *testing.T) {
	st := newTestStore(t, "research-coverage-activity.db")
	hour := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	insert := func(at time.Time, source models.Source, kind models.EventKind, session, actor string) {
		t.Helper()
		if err := st.InsertEvent(&models.Event{TS: at, Source: source, Kind: kind, SrcIP: "198.51.100.7",
			SessionID: session, ActorID: actor}); err != nil {
			t.Fatal(err)
		}
	}
	insert(hour.Add(time.Minute), models.SourceCowrie, models.KindConnect, "s1", "cowrie:a")
	insert(hour.Add(2*time.Minute), models.SourceCowrie, models.KindAccepted, "s1", "cowrie:a")
	insert(hour.Add(3*time.Minute), models.SourceCowrie, models.KindCommand, "s1", "cowrie:a")
	insert(hour.Add(4*time.Minute), models.SourceCowrie, models.KindFileUp, "s1", "cowrie:a")
	insert(hour.Add(5*time.Minute), models.SourceCowrie, models.KindFileDown, "s1", "cowrie:a")
	insert(hour.Add(6*time.Minute), models.SourceCowrie, models.KindTunnel, "s1", "cowrie:a")
	insert(hour.Add(7*time.Minute), models.SourceJournal, models.KindAccepted, "host", "")
	insert(hour.Add(time.Hour+time.Minute), models.SourceCowrie, models.KindConnect, "s2", "cowrie:b")
	insert(hour.Add(time.Hour+2*time.Minute), models.SourceCowrie, models.KindConnect, "s3", "cowrie:c")
	insert(hour.Add(time.Hour+3*time.Minute), models.SourceCowrie, models.KindCommand, "s2", "cowrie:b")
	insert(hour.Add(time.Hour+4*time.Minute), models.SourceJournal, models.KindAccepted, "host", "")
	// Boundary event belongs to the next hour and must not leak backwards.
	insert(hour.Add(2*time.Hour), models.SourceCowrie, models.KindConnect, "s4", "cowrie:d")

	got, err := st.ResearchHourActivityBetween(context.Background(), hour, hour.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("hour rows = %+v", got)
	}
	if got[0].Start != hour {
		t.Fatalf("first hour = %v, want %v", got[0].Start, hour)
	}
	wantFirst := ResearchHourActivity{Start: hour, Cowrie: ResearchHourSessions{Connected: 1, Accepted: 1, Commands: 1, Uploads: 1, UnclassifiedFiles: 1, Tunnels: 1}, JournalAccepted: 1}
	if got[0] != wantFirst {
		t.Fatalf("first hour = %+v, want %+v", got[0], wantFirst)
	}
	wantSecond := ResearchHourActivity{Start: hour.Add(time.Hour), Cowrie: ResearchHourSessions{Connected: 2, Commands: 1}, JournalAccepted: 1}
	if got[1] != wantSecond {
		t.Fatalf("second hour = %+v, want %+v", got[1], wantSecond)
	}
}

func TestResearchHourClassifiesLegacyFileEventsAtExactUTCWindow(t *testing.T) {
	st := newTestStore(t, "research-coverage-legacy-files.db")
	hour := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	end := hour.Add(time.Hour)
	for _, f := range []struct {
		ts           time.Time
		session, raw string
	}{
		{hour.Add(-time.Nanosecond), "outside-start", funnelNetworkRaw},
		{hour, "in-window", funnelFailedRaw},
		{end.Add(-time.Nanosecond), "in-window", funnelNetworkRaw},
		{end, "outside-end", funnelNetworkRaw},
	} {
		e := &models.Event{TS: f.ts, Source: models.SourceCowrie, Kind: models.KindFileDown,
			SessionID: f.session, ActorID: "fixture-actor", Raw: f.raw}
		if err := st.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
		makeResearchLegacy(t, st, e.ID, f.ts)
	}
	// Journal acceptances count records, not Cowrie sessions.
	for range 2 {
		if err := st.InsertEvent(&models.Event{TS: hour, Source: models.SourceJournal, Kind: models.KindAccepted}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.ResearchHourActivityBetween(t.Context(), hour, end)
	want := ResearchHourActivity{Start: hour, Cowrie: ResearchHourSessions{NetworkDownloads: 1, DownloadFailures: 1}, JournalAccepted: 2}
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("legacy hourly activity = %+v, %v; want %+v", got, err, want)
	}
}

func TestResearchDeploymentMetadataRejectsUnsafeTags(t *testing.T) {
	t.Setenv(ResearchSensorIDEnv, "sensor-01")
	t.Setenv(ResearchEpochEnv, "epoch/with/slash")
	t.Setenv(ResearchProfileEnv, "ssh-cowrie")
	t.Setenv(ResearchCowrieVersionEnv, "3.1.8")
	got := ResearchDeploymentMeta()
	if got.SensorID != "sensor-01" || got.Epoch != "" || got.Profile != "ssh-cowrie" || got.CowrieVersion != "3.1.8" {
		t.Fatalf("metadata = %+v", got)
	}
	if got.Complete() {
		t.Fatal("unsafe epoch accepted as complete metadata")
	}
}

func TestResearchCoverageCompleteValidatesStoredBracket(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	base := ResearchCoveragePoint{Bucket: start, Samples: 10, First: start.Add(15 * time.Second),
		Last: start.Add(285 * time.Second), MaxGap: 30 * time.Second}
	if !base.Complete() {
		t.Fatal("a quiet, exactly bracketed bucket with nine 30-second intervals must count")
	}
	for name, change := range map[string]func(*ResearchCoveragePoint){
		"first before bucket":        func(p *ResearchCoveragePoint) { p.Samples++; p.First = start.Add(-time.Second) },
		"last at exclusive boundary": func(p *ResearchCoveragePoint) { p.Samples++; p.Last = start.Add(ResearchCoverageBucket) },
		"off grid UTC bucket": func(p *ResearchCoveragePoint) {
			p.Bucket = start.Add(time.Second)
			p.First = p.First.Add(time.Second)
			p.Last = p.Last.Add(time.Second)
		},
		"negative gap":                  func(p *ResearchCoveragePoint) { p.MaxGap = -time.Second },
		"zero gap despite elapsed time": func(p *ResearchCoveragePoint) { p.MaxGap = 0 },
		"too few samples for span":      func(p *ResearchCoveragePoint) { p.Samples-- },
	} {
		t.Run(name, func(t *testing.T) {
			p := base
			change(&p)
			if p.Complete() {
				t.Fatalf("unsupported stored bracket counted as complete: %+v", p)
			}
		})
	}
}
