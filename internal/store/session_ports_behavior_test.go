package store

import (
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
		if _, err := st.db.Exec(`INSERT OR IGNORE INTO capture_file_jobs(event_id,state,result_sha256,expected_sha256,result_size,result_path,next_attempt_at,created_at,updated_at) VALUES (?,'archived',?,?,5,'fixture','','','')`, id, hash, expected); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.SessionBehaviorPerPort(t.Context(), start, end)
	want := map[int]PortBehaviorCounts{2222: {Connected: 7, Login: 1, Shell: 1, ArchivedSFTP: 1}, 0: {Connected: 1, Login: 1}}
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("per-port behavior = %+v, %v; want %+v", got, err, want)
	}
}
