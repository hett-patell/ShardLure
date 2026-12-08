package store

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func researchOutcomeEvent(t *testing.T, s *Store, ts time.Time, kind models.EventKind, session string) int64 {
	t.Helper()
	e := &models.Event{
		TS:        ts,
		Source:    models.SourceCowrie,
		Kind:      kind,
		SrcIP:     "203.0.113.44",
		SessionID: session,
		ActorID:   "cowrie:research",
	}
	if err := s.InsertEvent(e); err != nil {
		t.Fatal(err)
	}
	return e.ID
}

func researchOutcomeDownload(t *testing.T, s *Store, ts time.Time, session, name string) int64 {
	t.Helper()
	e := &models.Event{
		TS:        ts,
		Source:    models.SourceCowrie,
		Kind:      models.KindFileDown,
		SrcIP:     "203.0.113.44",
		SessionID: session,
		ActorID:   "cowrie:research",
		Filename:  name,
		Command:   "https://example.test/" + name,
	}
	if err := s.InsertEvent(e); err != nil {
		t.Fatal(err)
	}
	return e.ID
}

func makeResearchLegacy(t *testing.T, s *Store, id int64, ts time.Time) {
	t.Helper()
	// A pre-v20 row: variable-width offset timestamp and no exact ns key. The
	// research queries must still see it through the partial legacy index.
	if _, err := s.db.Exec("UPDATE events SET ts=?,ts_unix_ns=NULL WHERE id=?",
		ts.In(time.FixedZone("", -5*3600)).Format(time.RFC3339Nano), id); err != nil {
		t.Fatal(err)
	}
}

func findResearchOutcome(t *testing.T, sessions []ResearchOutcomeSession, id string) ResearchOutcomeSession {
	t.Helper()
	for _, sess := range sessions {
		if sess.SessionID == id {
			return sess
		}
	}
	t.Fatalf("session %q not found in %d rows", id, len(sessions))
	return ResearchOutcomeSession{}
}

func TestResearchOutcomesDisjointCategoriesAndPreAccept(t *testing.T) {
	s := newTestStore(t, "research-outcomes.db")
	base := time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)
	since, until := base, base.Add(2*time.Hour)
	now := until.Add(time.Hour)
	at := func(minutes int) time.Time { return base.Add(time.Duration(minutes) * time.Minute) }

	// noauth: a bare connect settles by grace.
	researchOutcomeEvent(t, s, at(10), models.KindConnect, "noauth")

	researchOutcomeEvent(t, s, at(10), models.KindConnect, "rejected")
	researchOutcomeEvent(t, s, at(11), models.KindFailedPass, "rejected")
	researchOutcomeEvent(t, s, at(12), models.KindFailedPass, "rejected")

	// noaction: a command BEFORE the accepted login must not become a
	// post-login command. A command timestamped before the connect is
	// misordered telemetry and is outside the session's observed lifetime.
	researchOutcomeEvent(t, s, at(10), models.KindCommand, "noaction")
	researchOutcomeEvent(t, s, at(11), models.KindConnect, "noaction")
	researchOutcomeEvent(t, s, at(12), models.KindCommand, "noaction")
	researchOutcomeEvent(t, s, at(12), models.KindFailedPass, "noaction")
	researchOutcomeEvent(t, s, at(13), models.KindAccepted, "noaction")

	// prestartAccepted: an accepted login stamped before the explicit connect
	// is outside the session lifetime; the session must stay no-auth rather
	// than becoming a command outcome from the later command.
	researchOutcomeEvent(t, s, at(10), models.KindAccepted, "prestartAccepted")
	researchOutcomeEvent(t, s, at(11), models.KindConnect, "prestartAccepted")
	researchOutcomeEvent(t, s, at(12), models.KindCommand, "prestartAccepted")

	researchOutcomeEvent(t, s, at(14), models.KindConnect, "tunnel")
	researchOutcomeEvent(t, s, at(15), models.KindAccepted, "tunnel")
	researchOutcomeEvent(t, s, at(16), models.KindTunnel, "tunnel")

	cmdConnect := researchOutcomeEvent(t, s, at(17), models.KindConnect, "commands")
	makeResearchLegacy(t, s, cmdConnect, at(17))
	researchOutcomeEvent(t, s, at(18), models.KindAccepted, "commands")
	researchOutcomeEvent(t, s, at(19), models.KindCommand, "commands")
	// A future timestamp beyond the caller's reference instant cannot inflate
	// the counters or move LastSeen.
	researchOutcomeEvent(t, s, now.Add(time.Hour), models.KindCommand, "commands")

	researchOutcomeEvent(t, s, at(20), models.KindConnect, "transfer")
	researchOutcomeEvent(t, s, at(21), models.KindAccepted, "transfer")
	researchOutcomeEvent(t, s, at(22), models.KindFileDown, "transfer")
	// An action after the window's end still belongs to a session that started
	// inside it; the window selects starts, not actions.
	researchOutcomeEvent(t, s, until.Add(30*time.Minute), models.KindFileDown, "transfer")

	researchOutcomeEvent(t, s, at(23), models.KindConnect, "mixed")
	researchOutcomeEvent(t, s, at(24), models.KindAccepted, "mixed")
	researchOutcomeEvent(t, s, at(25), models.KindCommand, "mixed")
	researchOutcomeEvent(t, s, at(26), models.KindTunnel, "mixed")

	// startsAtSince is included; startsBefore and startsAtUntil are not.
	researchOutcomeEvent(t, s, base, models.KindConnect, "startsAtSince")
	researchOutcomeEvent(t, s, at(1), models.KindAccepted, "startsAtSince")
	researchOutcomeEvent(t, s, at(2), models.KindCommand, "startsAtSince")

	researchOutcomeEvent(t, s, at(-10), models.KindConnect, "startsBefore")
	researchOutcomeEvent(t, s, at(5), models.KindAccepted, "startsBefore")
	researchOutcomeEvent(t, s, at(6), models.KindCommand, "startsBefore")

	legacyBefore := researchOutcomeEvent(t, s, at(-5), models.KindConnect, "legacyBefore")
	makeResearchLegacy(t, s, legacyBefore, at(-5))
	researchOutcomeEvent(t, s, at(7), models.KindCommand, "legacyBefore")

	researchOutcomeEvent(t, s, until, models.KindConnect, "startsAtUntil")
	researchOutcomeEvent(t, s, until.Add(time.Minute), models.KindAccepted, "startsAtUntil")
	researchOutcomeEvent(t, s, until.Add(2*time.Minute), models.KindCommand, "startsAtUntil")

	out, err := s.ResearchSessionOutcomes(context.Background(), ResearchOutcomeOptions{
		Since: since, Until: until, Now: now, Grace: ResearchOutcomeGrace,
		SessionLimit: 50, ContributionLimit: 100,
	})
	if err != nil {
		t.Fatalf("ResearchSessionOutcomes: %v", err)
	}
	if out.TotalSessions != 9 {
		t.Fatalf("cohort size = %d, want 9 (%+v)", out.TotalSessions, out.Sessions)
	}
	if out.IncompleteTotal != 0 {
		t.Fatalf("incomplete = %d, want 0", out.IncompleteTotal)
	}

	counts := make(map[string]int, len(out.Counts))
	for _, c := range out.Counts {
		counts[c.Category] = c.Sessions
	}
	want := map[string]int{
		ResearchOutcomeNoAuth:        2,
		ResearchOutcomeAuthRejected:  1,
		ResearchOutcomeAcceptedNoAct: 1,
		ResearchOutcomeTunnel:        1,
		ResearchOutcomeCommands:      2,
		ResearchOutcomeTransfer:      1,
		ResearchOutcomeMixed:         1,
		ResearchOutcomeIncomplete:    0,
	}
	if !reflect.DeepEqual(counts, want) {
		t.Fatalf("counts = %#v, want %#v", counts, want)
	}
	if out.RequestModes != (ResearchRequestModeCounts{Unavailable: 6}) {
		t.Fatalf("historical sessions must not infer modes: %+v", out.RequestModes)
	}
	rejected := findResearchOutcome(t, out.Sessions, "rejected")
	if rejected.Outcome != ResearchOutcomeAuthRejected || rejected.FailedAttempts != 2 || !rejected.AcceptedAt.IsZero() {
		t.Fatalf("rejected session = %+v", rejected)
	}
	for _, dropped := range []string{"startsBefore", "startsAtUntil", "legacyBefore"} {
		for _, sess := range out.Sessions {
			if sess.SessionID == dropped {
				t.Fatalf("session %q started outside the window but was included", dropped)
			}
		}
	}

	noaction := findResearchOutcome(t, out.Sessions, "noaction")
	if noaction.Outcome != ResearchOutcomeAcceptedNoAct || noaction.FailedAttempts != 1 || noaction.PostCommands != 0 || noaction.Commands != 1 {
		t.Fatalf("pre-accept command leaked into post-login stats: %+v", noaction)
	}
	prestart := findResearchOutcome(t, out.Sessions, "prestartAccepted")
	if prestart.Outcome != ResearchOutcomeNoAuth || prestart.PostCommands != 0 || prestart.Commands != 1 {
		t.Fatalf("pre-start accepted login leaked into the session: %+v", prestart)
	}
	transfer := findResearchOutcome(t, out.Sessions, "transfer")
	if transfer.Outcome != ResearchOutcomeTransfer || transfer.PostTransfers != 2 {
		t.Fatalf("post-window transfer not counted: %+v", transfer)
	}
	commands := findResearchOutcome(t, out.Sessions, "commands")
	if commands.Completeness != researchCompletenessGrace || commands.Outcome != ResearchOutcomeCommands {
		t.Fatalf("legacy connect session not classified by grace: %+v", commands)
	}
	if commands.PostCommands != 1 || commands.Commands != 1 || commands.LastSeen.After(now) {
		t.Fatalf("pre-start or future telemetry leaked into the session: %+v", commands)
	}

	// Contribution rows name exact events, exclude pre-accept actions, and are
	// bounded (newest first).
	for _, c := range out.Contributions {
		if c.EventID <= 0 {
			t.Fatalf("contribution lacks event id: %+v", c)
		}
		if c.SessionID == "noaction" {
			t.Fatalf("pre-accept contribution returned: %+v", c)
		}
	}
	bounded, err := s.ResearchSessionOutcomes(context.Background(), ResearchOutcomeOptions{
		Since: since, Until: until, Now: now, Grace: ResearchOutcomeGrace,
		SessionLimit: 1, ContributionLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bounded.Sessions) != 1 || len(bounded.Contributions) != 2 {
		t.Fatalf("pages not bounded: sessions=%d contributions=%d", len(bounded.Sessions), len(bounded.Contributions))
	}
	if bounded.Contributions[0].TS.Before(bounded.Contributions[1].TS) {
		t.Fatalf("contributions not newest first: %+v", bounded.Contributions)
	}
}

func TestResearchOutcomesClosedGraceAndIncomplete(t *testing.T) {
	s := newTestStore(t, "research-completeness.db")
	base := time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)
	since, until := base, base.Add(time.Hour)
	now := base.Add(2 * time.Hour)

	// closed: cowrie.session.closed's duration settles the session even while
	// its last event is inside the grace period.
	researchOutcomeEvent(t, s, base.Add(10*time.Minute), models.KindConnect, "closed")
	researchOutcomeEvent(t, s, base.Add(11*time.Minute), models.KindAccepted, "closed")
	researchOutcomeEvent(t, s, now.Add(-time.Minute), models.KindCommand, "closed")
	if err := s.RecordSessionDuration("closed", 5*60*1000); err != nil {
		t.Fatal(err)
	}

	// grace: no close row, and the last observed action is older than grace.
	researchOutcomeEvent(t, s, base.Add(20*time.Minute), models.KindConnect, "grace")
	researchOutcomeEvent(t, s, base.Add(21*time.Minute), models.KindAccepted, "grace")
	researchOutcomeEvent(t, s, now.Add(-20*time.Minute), models.KindCommand, "grace")

	// incomplete: no close row and recent activity, so no outcome is guessed.
	researchOutcomeEvent(t, s, base.Add(30*time.Minute), models.KindConnect, "incomplete")
	researchOutcomeEvent(t, s, base.Add(31*time.Minute), models.KindAccepted, "incomplete")
	researchOutcomeEvent(t, s, now.Add(-5*time.Minute), models.KindCommand, "incomplete")

	// A failed attempt does not settle a session with recent activity.
	researchOutcomeEvent(t, s, base.Add(40*time.Minute), models.KindConnect, "unfinishedFailure")
	researchOutcomeEvent(t, s, now.Add(-2*time.Minute), models.KindFailedPass, "unfinishedFailure")

	out, err := s.ResearchSessionOutcomes(context.Background(), ResearchOutcomeOptions{
		Since: since, Until: until, Now: now, Grace: ResearchOutcomeGrace,
	})
	if err != nil {
		t.Fatalf("ResearchSessionOutcomes: %v", err)
	}
	closed := findResearchOutcome(t, out.Sessions, "closed")
	if closed.Completeness != researchCompletenessClosed || closed.Outcome != ResearchOutcomeCommands {
		t.Fatalf("closed session = %+v", closed)
	}
	grace := findResearchOutcome(t, out.Sessions, "grace")
	if grace.Completeness != researchCompletenessGrace || grace.Outcome != ResearchOutcomeCommands {
		t.Fatalf("grace session = %+v", grace)
	}
	inc := findResearchOutcome(t, out.Sessions, "incomplete")
	if inc.Completeness != researchCompletenessIncomplete || inc.Outcome != ResearchOutcomeIncomplete || inc.PostCommands != 1 {
		t.Fatalf("incomplete session = %+v", inc)
	}
	unfinished := findResearchOutcome(t, out.Sessions, "unfinishedFailure")
	if unfinished.Outcome != ResearchOutcomeIncomplete || unfinished.FailedAttempts != 1 {
		t.Fatalf("recent failed login must remain incomplete, got %+v", unfinished)
	}
	if out.IncompleteTotal != 2 || len(out.Incomplete) != 2 {
		t.Fatalf("incomplete total/list = %d/%d, want 2/2", out.IncompleteTotal, len(out.Incomplete))
	}
	counts := make(map[string]int, len(out.Counts))
	for _, c := range out.Counts {
		counts[c.Category] = c.Sessions
	}
	if counts[ResearchOutcomeCommands] != 2 || counts[ResearchOutcomeIncomplete] != 2 {
		t.Fatalf("counts = %#v", counts)
	}
}

func TestResearchOutcomesAndArchiveEmpty(t *testing.T) {
	s := newTestStore(t, "research-empty.db")
	base := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	out, err := s.ResearchSessionOutcomes(context.Background(), ResearchOutcomeOptions{
		Since: base, Until: base.Add(time.Hour), Now: base.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("ResearchSessionOutcomes: %v", err)
	}
	if out.TotalSessions != 0 || len(out.Sessions) != 0 || out.IncompleteTotal != 0 || len(out.Contributions) != 0 {
		t.Fatalf("empty cohort = %+v", out)
	}
	if len(out.Counts) != len(researchOutcomeOrder) {
		t.Fatalf("counts = %+v, want one zero row per category", out.Counts)
	}
	for _, c := range out.Counts {
		if c.Sessions != 0 {
			t.Fatalf("empty cohort count = %+v", c)
		}
	}
	archive, err := s.ResearchSessionArchive(context.Background(), "missing", 200)
	if err != nil {
		t.Fatalf("ResearchSessionArchive: %v", err)
	}
	if archive.TotalTransfers != 0 || archive.ArchivedJobs != 0 || archive.ArchivedDistinctHashes != 0 || len(archive.Transfers) != 0 {
		t.Fatalf("empty archive = %+v", archive)
	}
}

func TestResearchArchiveDistinctHashesFailuresAndNoJob(t *testing.T) {
	s := newTestStore(t, "research-archive.db")
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	const sameHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	researchOutcomeEvent(t, s, now.Add(-30*time.Minute), models.KindConnect, "arch")
	researchOutcomeEvent(t, s, now.Add(-29*time.Minute), models.KindAccepted, "arch")
	first := researchOutcomeDownload(t, s, now.Add(-20*time.Minute), "arch", "first.bin")
	second := researchOutcomeDownload(t, s, now.Add(-19*time.Minute), "arch", "second.bin")
	failed := researchOutcomeDownload(t, s, now.Add(-18*time.Minute), "arch", "failed.bin")
	other := researchOutcomeDownload(t, s, now.Add(-17*time.Minute), "other", "other.bin")

	ctx := context.Background()
	if _, err := s.DiscoverFileCaptures(ctx, 100); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.ClaimFileCaptures(ctx, now, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	byEvent := make(map[int64]FileCaptureJob, len(jobs))
	for _, job := range jobs {
		byEvent[job.EventID] = job
	}
	for _, id := range []int64{first, second, other} {
		job, ok := byEvent[id]
		if !ok {
			t.Fatalf("event %d has no claimed job", id)
		}
		if err := s.CompleteFileCapture(ctx, job, now.Add(time.Second), FileCaptureResult{
			Status: FileCaptureArchived, LocalPath: "/inert/evidence/result", SHA256: sameHash, SizeBytes: 96,
		}); err != nil {
			t.Fatalf("archive event %d: %v", id, err)
		}
	}
	job, ok := byEvent[failed]
	if !ok {
		t.Fatalf("failed event has no claimed job")
	}
	if err := s.CompleteFileCapture(ctx, job, now.Add(time.Second), FileCaptureResult{
		Status: FileCaptureFailed, Reason: FileCaptureWriteFailure,
	}); err != nil {
		t.Fatalf("fail event: %v", err)
	}
	// A transfer recorded after discovery never gets a job. It must still be
	// visible as an exact event with an explicit no-job state.
	noJob := researchOutcomeDownload(t, s, now.Add(-16*time.Minute), "arch", "nojob.bin")
	received := int64(1)
	if err := s.RecordResearchSensorObservations(ctx, []ResearchSensorObservation{
		{TS: now.Add(-21 * time.Minute), SessionID: "arch", SrcIP: "192.0.2.1", Transfer: ResearchTransferObservation{Protocol: "scp", Outcome: "partial", ReceivedBytes: &received}},
		{TS: now.Add(-20 * time.Minute), SessionID: "arch", SrcIP: "192.0.2.1", Transfer: ResearchTransferObservation{Protocol: "scp", Outcome: "partial", ReceivedBytes: &received}},
		{TS: now.Add(-15 * time.Minute), SessionID: "arch", SrcIP: "192.0.2.1", Transfer: ResearchTransferObservation{Protocol: "sftp", Outcome: "closed_unknown"}},
		{TS: now.Add(-15 * time.Minute), SessionID: "other", SrcIP: "192.0.2.1", Transfer: ResearchTransferObservation{Protocol: "sftp", Outcome: "quota"}},
	}); err != nil {
		t.Fatal(err)
	}
	page, err := s.ResearchSessionArchive(ctx, "arch", 1)
	if err != nil {
		t.Fatal(err)
	}
	wantCounts := []ResearchTransferObservationCount{{"scp", "partial_unknown", 2}, {"sftp", "closed_unknown", 1}}
	if page.TotalTransfers != 4 || page.ArchivedJobs != 2 || page.TotalTransferObservations != 3 ||
		!reflect.DeepEqual(page.TransferObservationCounts, wantCounts) || len(page.TransferObservations) != 1 ||
		page.TransferObservations[0].Protocol != "sftp" || page.TransferObservations[0].Outcome != "closed_unknown" {
		t.Fatalf("independent sensor counts and bounded page = %+v, want counts %+v", page, wantCounts)
	}

	archive, err := s.ResearchSessionArchive(ctx, "arch", 200)
	if err != nil {
		t.Fatalf("ResearchSessionArchive: %v", err)
	}
	if archive.TotalTransfers != 4 || archive.ArchivedJobs != 2 || archive.ArchivedDistinctHashes != 1 {
		t.Fatalf("archive totals = %+v, want 4 transfers / 2 archived / 1 distinct", archive)
	}
	if len(archive.Transfers) != 4 {
		t.Fatalf("transfer page = %d, want 4", len(archive.Transfers))
	}
	foundNoJob, foundFailed, archivedHashes := false, false, 0
	for _, transfer := range archive.Transfers {
		switch transfer.EventID {
		case first, second:
			if transfer.State != FileCaptureArchived || transfer.ResultSHA256 != sameHash {
				t.Fatalf("archived transfer = %+v", transfer)
			}
			archivedHashes++
		case failed:
			foundFailed = true
			if transfer.State != FileCaptureFailed || transfer.Reason != FileCaptureWriteFailure {
				t.Fatalf("failed transfer = %+v", transfer)
			}
			if strings.Contains(transfer.Reason, "/") {
				t.Fatalf("reason leaked a path: %q", transfer.Reason)
			}
		case other:
			t.Fatalf("another session's transfer leaked into the archive")
		case noJob:
			foundNoJob = true
			if transfer.JobID != 0 || transfer.State != "" {
				t.Fatalf("no-job transfer = %+v", transfer)
			}
		}
	}
	if archivedHashes != 2 || !foundFailed || !foundNoJob {
		t.Fatalf("transfers = %+v", archive.Transfers)
	}

	// Repeated archive reads are stable and keep the adjudicated distinct count,
	// not a per-event count.
	again, err := s.ResearchSessionArchive(ctx, "arch", 200)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(archive, again) {
		t.Fatalf("repeated archive differs:\nfirst  %+v\nsecond %+v", archive, again)
	}
}
