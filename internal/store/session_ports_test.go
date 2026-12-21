package store

import (
	"maps"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestSessionsPerPort(t *testing.T) {
	st := newTestStore(t, "session-ports.db")
	since := time.Date(2026, 9, 21, 10, 0, 0, 0, time.UTC)
	until := since.Add(time.Hour)
	connect := func(id, raw string) {
		t.Helper()
		aggregateTimeEvent(t, st, "2026-09-21T10:00:00Z", true, models.KindConnect, func(e *models.Event) {
			e.SessionID, e.Raw = id, raw
		})
	}
	connect("one", `{"dst_port":22,"src_port":55555}`)
	connect("one", `{"dst_port":"22"}`)
	connect("two", `{"dst_port":"2022"}`)
	connect("two", `{"dst_port":null}`)
	connect("three", `{"dst_port":22}`)
	connect("", `{"dst_port":22}`)
	connect("conflict", `{"dst_port":22}`)
	connect("conflict", `{"dst_port":8022}`)
	for _, raw := range []string{`{`, `{}`, `{"dst_port":true}`, `{"dst_port":0}`, `{"dst_port":-1}`,
		`{"dst_port":65536}`, `{"dst_port":22.9}`, `{"dst_port":"22/tcp"}`} {
		connect(raw, raw)
	}
	for _, ts := range []string{"2026-09-21T10:59:59.999999999+01:00", "2026-09-21T11:59:59.999999999+01:00", "2026-09-21T12:00:00+01:00"} {
		aggregateTimeEvent(t, st, ts, false, models.KindConnect, func(e *models.Event) {
			e.SessionID, e.Raw = ts, `{"dst_port":8022}`
		})
	}
	for _, change := range []func(*models.Event){
		func(e *models.Event) { e.Kind, e.DstPort = models.KindTunnel, 443 },
		func(e *models.Event) { e.Kind = models.KindClientVersion },
		func(e *models.Event) { e.ActorID = "" },
		func(e *models.Event) { e.Source = models.SourceJournal },
		func(e *models.Event) { e.TS = until },
	} {
		aggregateTimeEvent(t, st, "2026-09-21T10:30:00Z", true, models.KindConnect, func(e *models.Event) {
			e.Raw = `{"dst_port":443}`
			change(e)
		})
	}
	got, err := st.SessionsPerPort(t.Context(), since, until)
	want := map[int]int{22: 2, 2022: 1, 8022: 1, 0: 9}
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("sessions per listener = %v, %v; want %v", got, err, want)
	}
	activity, err := st.WindowActivityBetween(since, until)
	if err != nil || activity.Cowrie.Connected != 13 {
		t.Fatalf("sensor activity = %+v, %v; want 13 connections", activity, err)
	}
}
