package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func testYieldAccess(t *testing.T, st *Store, from time.Time) IntelYieldAccess {
	t.Helper()
	tx, err := st.db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	a, err := readIntelYieldAccess(t.Context(), tx, from, from.Add(7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestIntelYieldAccessCohortAndAuthentication(t *testing.T) {
	st := newTestStore(t, "access-yield.db")
	from := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	const peer = "192.0.2.10"
	event := func(s string, off time.Duration, k models.EventKind, raw string) {
		t.Helper()
		aggregateTimeEvent(t, st, from.Add(off).Format(time.RFC3339Nano), true, k, func(e *models.Event) { e.SessionID, e.Raw, e.SrcIP = s, raw, peer })
	}
	const c22 = `{"dst_port":22}`
	const pw = `{"password":"fixture-not-exported"}`
	const key = `{"fingerprint":"fixture","type":"ssh-test"}`
	for _, sid := range []string{"both", "key-only", "forward", "pre-only", "peer-mismatch", "quiet", "badraw"} {
		event(sid, time.Second, models.KindConnect, c22)
	}
	event("both", time.Second, models.KindConnect, c22)      // repeated connect must not multiply a session
	event("both", 2*time.Second, models.KindFailedPass, key) // legacy misclassification
	event("both", 3*time.Second, models.KindAccepted, pw)
	event("both", 4*time.Second, models.KindCommand, "{}")
	event("key-only", 3*time.Second, models.KindFailedPass, key)
	event("key-only", 4*time.Second, models.KindFailedKey, key)
	event("forward", 3*time.Second, models.KindAccepted, pw)
	event("forward", 4*time.Second, models.KindTunnel, `{"dst_port":443}`)
	event("pre-only", 5*time.Second, models.KindAccepted, key) // key acceptance is not rejection or password
	event("badraw", 6*time.Second, models.KindFailedPass, `{`) // uncertain auth; not proof of password or silence
	event("quiet", 6*time.Second, models.KindClientVersion, `{}`)
	event("not-started", 8*time.Second, models.KindAccepted, pw)
	event("peer-mismatch", 7*24*time.Hour, models.KindAccepted, pw) // exclusive end
	event("both", 7*24*time.Hour, models.KindTunnel, "{}")
	event("late-alt", 6*24*time.Hour, models.KindConnect, `{"dst_port":"2022"}`)
	event("unknown", time.Second, models.KindConnect, `{"dst_port":true}`)
	event("conflict", time.Second, models.KindConnect, c22)
	event("conflict", 2*time.Second, models.KindConnect, `{"dst_port":8022}`)
	for _, edit := range []func(*models.Event){func(e *models.Event) { e.Source = models.SourceJournal; e.SessionID = "host-only" }, func(e *models.Event) { e.ActorID = "" }} {
		aggregateTimeEvent(t, st, from.Format(time.RFC3339Nano), true, models.KindConnect, func(e *models.Event) { e.SessionID = "source-filter"; e.Raw = c22; edit(e) })
	}
	mode := func(id, ip, req string, off time.Duration) ResearchSensorObservation {
		return ResearchSensorObservation{TS: from.Add(off), SessionID: id, SrcIP: ip, RequestMode: req}
	}
	n := int64(1)
	if err := st.RecordResearchSensorObservations(t.Context(), []ResearchSensorObservation{
		mode("both", peer, "shell", 4*time.Second), mode("both", peer, "exec", 5*time.Second), mode("both", peer, "sftp", 6*time.Second),
		{TS: from.Add(7 * time.Second), SessionID: "both", SrcIP: peer, Transfer: ResearchTransferObservation{Protocol: "scp", Outcome: "length_matched", ReceivedBytes: &n, DeclaredBytes: &n}},
		mode("pre-only", peer, "shell", 2*time.Second), // before admission so admission remains untyped
		mode("peer-mismatch", "192.0.2.11", "shell", 3*time.Second),
		{TS: from.Add(2 * time.Second), SessionID: "quiet", SrcIP: peer, Closed: true},
		mode("quiet", peer, "sftp", 3*time.Second), // after exact close; not a session action
	}); err != nil {
		t.Fatal(err)
	}
	a := testYieldAccess(t, st, from)
	if a.ConnectedSessions != 11 || len(a.Ports) != 3 {
		t.Fatalf("unexpected cohort %+v", a)
	}
	want := IntelYieldPort{Port: 22, ObservedUTCDays: 1, Connected: 8, HandshakeOnly: 3, PasswordAuth: 2, KeyRejection: 2, Admitted: 3, ShellRequested: 2, ExecRequested: 1, Command: 1, SFTPRequested: 1, SCPObserved: 1, Forwarding: 1, AdmittedUntyped: 2, AdmittedUntypedForwarding: 1, AdmittedUntypedNoPostActivity: 1}
	if got := a.Ports[1]; got != want {
		t.Fatalf("port 22 %+v, want %+v", got, want)
	}
	if a.Ports[0].Port != 0 || a.Ports[0].Connected != 2 || a.Ports[2].Port != 2022 || a.Ports[2].ObservedUTCDays != 1 {
		t.Fatalf("unknown/alternative port: %+v", a.Ports)
	}
	if a.Coverage.SeriesAvailable || a.Coverage.UnknownBuckets != 2016 || a.Coverage.CoveredBuckets != 0 {
		t.Fatalf("missing optional coverage: %+v", a.Coverage)
	}
}

func TestIntelYieldCoverageMixedEpochAndGap(t *testing.T) {
	st := newTestStore(t, "coverage-yield.db")
	from := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	if err := st.ensureResearchCoverage(); err != nil {
		t.Fatal(err)
	}
	insert := func(n int, epoch string, failures, restarts int) {
		t.Helper()
		at := from.Unix() + int64(n*ResearchCoverageBucketSeconds)
		_, err := st.db.Exec("INSERT INTO research_coverage(bucket,source,epoch,samples,failures,first_at,last_at,max_gap,restarts,updated_at) VALUES (?,'cowrie',?,60,?,?,?,5,?,'')", at, epoch, failures, at+2, at+297, restarts)
		if err != nil {
			t.Fatal(err)
		}
	}
	insert(0, "a", 0, 0)
	insert(1, "a", 0, 0)
	insert(1, "b", 0, 0) // cannot cover twice
	insert(2, "a", 1, 0)
	insert(3, "a", 0, 1)
	insert(2016, "a", 0, 0)
	a := testYieldAccess(t, st, from)
	if !a.Coverage.SeriesAvailable || a.Coverage.ExpectedBuckets != 2016 || a.Coverage.CoveredBuckets != 1 || a.Coverage.GapBuckets != 1 || a.Coverage.UnknownBuckets != 2014 || a.Ports == nil {
		t.Fatalf("coverage %+v", a)
	}
}

// Legacy event times may have offsets or variable fractional precision; a
// local date prefix is not a UTC cohort. A typed observation needs the same
// source address as its connect even if an unrelated peer reused the ID.
func TestIntelYieldAccessLegacyUTCAndCollisions(t *testing.T) {
	st := newTestStore(t, "legacy-yield.db")
	from := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	rec := func(id, ip, ts string, k models.EventKind, raw string) {
		t.Helper()
		aggregateTimeEvent(t, st, ts, false, k, func(e *models.Event) { e.SessionID = id; e.SrcIP = ip; e.Raw = raw })
	}
	const ip = "192.0.2.10"
	const other = "192.0.2.11"
	const port = `{"dst_port":"22"}`
	rec("within", ip, "2026-12-11T05:30:00+05:30", models.KindConnect, port)
	rec("within", ip, "2026-12-17T23:59:59.999999999Z", models.KindAccepted, `{"password":""}`)
	rec("later", ip, "2026-12-18T00:59:59.999999999+01:00", models.KindConnect, port)
	rec("early", ip, "2026-12-10T23:59:59.999999999Z", models.KindConnect, port)
	rec("end", ip, "2026-12-18T05:30:00+05:30", models.KindConnect, port)
	rec("collision", ip, "2026-12-13T09:00:00Z", models.KindConnect, port)
	rec("collision", other, "2026-12-13T09:00:00Z", models.KindConnect, `{"dst_port":2022}`)
	rec("collision", ip, "2026-12-13T09:00:01Z", models.KindAccepted, `{"password":"fixture"}`)
	if err := st.RecordResearchSensorObservations(t.Context(), []ResearchSensorObservation{
		{SessionID: "collision", SrcIP: other, TS: from.Add(57*time.Hour + 2*time.Second), RequestMode: "shell"},
	}); err != nil {
		t.Fatal(err)
	}
	a := testYieldAccess(t, st, from)
	if a.ConnectedSessions != 3 || len(a.Ports) != 2 {
		t.Fatalf("legacy cohort %+v", a)
	}
	unknown, known := a.Ports[0], a.Ports[1]
	if unknown.Port != 0 || unknown.Connected != 1 || unknown.AdmittedUntyped != 1 || unknown.ShellRequested != 1 || known.Port != 22 || known.ObservedUTCDays != 2 || known.Connected != 2 || known.PasswordAuth != 1 {
		t.Fatalf("UTC/cohort/collision: %+v", a)
	}
}

// The marker population is deterministic, synthetic and contains no user
// database contents. Keep setup out of the timer so builds can compare the
// aggregate query cost independently of inserts or migrations.
func BenchmarkIntelYieldAccess(b *testing.B) {
	st, err := Open(filepath.Join(b.TempDir(), "synthetic.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { st.Close() })
	const connections = 33664
	from := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	for i, marker := range []struct{ kind, raw string }{{"connect", `{"dst_port":22}`}, {"failed_password", `{"password":"synthetic"}`}} {
		_, err := st.db.Exec(`WITH RECURSIVE inputs(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM inputs WHERE n<?)
INSERT INTO events(ts,ts_unix_ns,source,kind,src_ip,session_id,actor_id,raw)
SELECT ?,?,'cowrie',?,'192.0.2.10','session-'||n,'actor',? FROM inputs`, connections, formatFixedUTC(from.Add(time.Duration(i)*time.Second)), from.UnixNano()+int64(i)*int64(time.Second), marker.kind, marker.raw)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tx, err := st.db.BeginTx(b.Context(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			b.Fatal(err)
		}
		a, err := readIntelYieldAccess(b.Context(), tx, from, from.Add(7*24*time.Hour))
		tx.Rollback()
		if err != nil || a.ConnectedSessions != connections || len(a.Ports) != 1 || a.Ports[0].PasswordAuth != connections {
			b.Fatalf("unexpected aggregate %+v: %v", a, err)
		}
	}
}
