package store

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestPortBehaviorCohort(t *testing.T) {
	st := newTestStore(t, "port-comparison.db")
	start := time.Date(2026, 9, 21, 10, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	write := func(id string, off time.Duration, kind models.EventKind, raw, ip string, native bool) int64 {
		t.Helper()
		return aggregateTimeEvent(t, st, start.Add(off).Format(time.RFC3339Nano), native, kind, func(e *models.Event) {
			e.SessionID, e.Raw, e.SrcIP = id, raw, ip
		})
	}
	ip := "192.0.2.10"
	for _, sid := range []string{"active", "exec", "wrong-ip", "archless", "timeout", "nohash", "late-login", "missing"} {
		raw := `{"dst_port":"2222"}`
		if sid == "missing" {
			raw = "{}"
		}
		write(sid, time.Second, models.KindConnect, raw, ip, true)
	}
	write("active", time.Second, models.KindConnect, `{"dst_port":2222}`, ip, false)
	for _, kind := range []models.EventKind{models.KindFailedPass, models.KindInvalidUser, models.KindAccepted} {
		write("active", 2*time.Second, kind, "{}", ip, true)
	}
	write("missing", 2*time.Second, models.KindFailedKey, "{}", ip, false)
	write("late-login", time.Nanosecond, models.KindAccepted, "{}", ip, true) // before connection
	write("late-login", time.Hour, models.KindAccepted, "{}", ip, true)       // exclusive cutoff
	write("exec", 2*time.Second, models.KindCommand, "{}", ip, true)          // an exec command is not a shell request
	write("wrong-ip", 2*time.Second, models.KindAccepted, "{}", "192.0.2.11", true)
	obs := func(sid, mode, src string) ResearchSensorObservation {
		return ResearchSensorObservation{TS: start.Add(3 * time.Second), SessionID: sid, SrcIP: src, RequestMode: mode}
	}
	if err := st.RecordResearchSensorObservations(t.Context(), []ResearchSensorObservation{
		obs("active", "shell", ip), obs("active", "shell", ip), obs("exec", "exec", ip), obs("wrong-ip", "shell", "192.0.2.11")}); err != nil {
		t.Fatal(err)
	}
	for _, sid := range []string{"active", "active", "timeout", "archless", "nohash", "orphan"} {
		reason := "closed"
		if sid == "timeout" {
			reason = "connection_lost"
		}
		id := write(sid, 4*time.Second, models.KindFileUp, `{"eventid":"cowrie.session.file_upload","sftp_close_reason":"`+reason+`"}`, ip, true)
		if sid == "archless" {
			continue
		}
		hash := strings.Repeat("a", 64)
		expected := hash
		if sid == "nohash" {
			expected = ""
		}
		if _, err := st.db.Exec("UPDATE events SET sha256=? WHERE id=?", hash, id); err != nil {
			t.Fatal(err)
		}
		yieldEvidenceArtifact(t, st, fmt.Sprintf("cowrie-event:%d", id), hash, start, 5, 0, "cowrie_file_download")
		if _, err := st.db.Exec(`INSERT OR IGNORE INTO capture_file_jobs(event_id,state,result_sha256,expected_sha256,result_size,result_path,next_attempt_at,created_at,updated_at) VALUES (?,'archived',?,?,5,'/private/synthetic','','','')`, id, hash, expected); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.SessionBehaviorPerPort(t.Context(), start, end)
	want := map[int]PortBehaviorCounts{2222: {Connected: 7, Login: 1, Shell: 1, ArchivedSFTP: 1}, 0: {Connected: 1, Login: 1}}
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("per-port behavior = %+v, %v; want %+v", got, err, want)
	}
}

func TestPortBehaviorSharesMatchedArchiveReceipt(t *testing.T) {
	st := newTestStore(t, "port-receipts.db")
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	const closed = `{"eventid":"cowrie.session.file_upload","sftp_close_reason":"closed"}`
	const hash = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	for i, q := range []string{
		"", // fully matched
		"DELETE FROM artifacts WHERE url='cowrie-event:'||?1",
		"UPDATE artifacts SET fetch_epoch=1 WHERE url='cowrie-event:'||?1",
		"UPDATE artifacts SET origin='cowrie_download' WHERE url='cowrie-event:'||?1",
		"UPDATE artifacts SET local_path='different' WHERE url='cowrie-event:'||?1",
		"UPDATE events SET sha256='' WHERE id=?1",
		"UPDATE events SET sha256=printf('%064d',1) WHERE id=?1",
		"UPDATE capture_file_jobs SET result_size=99 WHERE event_id=?1",
		"UPDATE artifacts SET status='pending' WHERE url='cowrie-event:'||?1",
	} {
		sid := fmt.Sprintf("session-%d", i)
		aggregateTimeEvent(t, st, captureTime(start), true, models.KindConnect, func(e *models.Event) {
			e.SessionID, e.SrcIP, e.Raw = sid, "192.0.2.1", `{"dst_port":22}`
		})
		id := yieldEvidenceFixture(t, st, start.Add(time.Second), sid, "file_upload", closed, hash, "archived", "", 17)
		if _, err := st.db.Exec("UPDATE events SET actor_id='fixture' WHERE id=?", id); err != nil {
			t.Fatal(err)
		}
		if q != "" {
			if _, err := st.db.Exec(q, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	counts, err := st.SessionBehaviorPerPort(t.Context(), start, start.Add(time.Hour))
	if err != nil || counts[22] != (PortBehaviorCounts{Connected: 9, ArchivedSFTP: 1}) {
		t.Errorf("port archive evidence = %+v, %v", counts, err)
	}
	weekly := getYieldEvidence(t, st, start, start.Add(time.Hour))
	if weekly.MatchedSFTPNormalClose != 1 {
		t.Errorf("weekly matched closed = %d", weekly.MatchedSFTPNormalClose)
	}
	alerts, err := st.RecentArchiveSignals(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var closedN int
	for _, a := range alerts {
		if a.ClosedSFTP {
			closedN++
		}
	}
	if closedN != 1 {
		t.Errorf("matched close alerts = %d, want 1", closedN)
	}
}

func TestPortBehaviorFencesEveryActionAtFirstMatchingClose(t *testing.T) {
	st := newTestStore(t, "port-lifetimes.db")
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	const ip = "192.0.2.1"
	const closed = `{"eventid":"cowrie.session.file_upload","sftp_close_reason":"closed"}`
	closeAt := start.Add(3 * time.Second)
	event := func(id string, at time.Time, kind models.EventKind, raw string) {
		t.Helper()
		aggregateTimeEvent(t, st, captureTime(at), true, kind, func(e *models.Event) { e.SessionID, e.SrcIP, e.Raw = id, ip, raw })
	}
	var obs []ResearchSensorObservation
	for i, sid := range []string{"late", "both", "equal", "other-peer"} {
		event(sid, start, models.KindConnect, fmt.Sprintf(`{"dst_port":%d}`, 2200+i))
		peer := ip
		if sid == "other-peer" {
			peer = "192.0.2.2"
		}
		// Ignore a close from before connect, and pick the FIRST matching close after connect.
		for _, at := range []time.Time{start.Add(-time.Second), closeAt, closeAt.Add(2 * time.Second)} {
			obs = append(obs, ResearchSensorObservation{SessionID: sid, SrcIP: peer, TS: at, Closed: true})
		}
		var actions []time.Time
		switch sid {
		case "equal":
			actions = []time.Time{closeAt}
		case "both":
			actions = []time.Time{closeAt.Add(-time.Nanosecond), closeAt.Add(time.Nanosecond)}
		default:
			actions = []time.Time{closeAt.Add(time.Nanosecond)}
		}
		for _, at := range actions {
			event(sid, at, models.KindAccepted, "{}")
			obs = append(obs, ResearchSensorObservation{SessionID: sid, SrcIP: ip, TS: at, RequestMode: "shell"})
			id := yieldEvidenceFixture(t, st, at, sid, "file_upload", closed, strings.Repeat("a", 64), "archived", "", 17)
			if _, err := st.db.Exec("UPDATE events SET actor_id='fixture' WHERE id=?", id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.RecordResearchSensorObservations(t.Context(), obs); err != nil {
		t.Fatal(err)
	}
	got, err := st.SessionBehaviorPerPort(t.Context(), start, start.Add(time.Hour))
	yes := PortBehaviorCounts{Connected: 1, Login: 1, Shell: 1, ArchivedSFTP: 1}
	if want := map[int]PortBehaviorCounts{2200: {Connected: 1}, 2201: yes, 2202: yes, 2203: yes}; err != nil || !maps.Equal(got, want) {
		t.Fatalf("fenced lifetimes: %+v, %v; want %+v", got, err, want)
	}
}
