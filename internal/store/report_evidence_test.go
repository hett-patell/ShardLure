package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestReportEvidenceGroupsUsernamesForStreaming(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "ordered.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	for _, user := range []string{"root", "admin", "root", "?", "", "Root", "admin"} {
		if err := st.InsertEvent(&models.Event{TS: now, SrcIP: "8.8.8.8", Source: models.SourceJournal,
			ActorID: "journal:8.8.8.8", Kind: models.KindFailedPass, Username: user}); err != nil {
			t.Fatal(err)
		}
	}
	var users []string
	err = st.IterateReportEvidence(context.Background(), []string{"8.8.8.8"}, now.Add(-time.Hour), now, now, func(r *ReportEvidenceRow) {
		for range r.Count {
			users = append(users, r.Event.Username)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"", "?", "Root", "admin", "admin", "root", "root"}; !reflect.DeepEqual(users, want) {
		t.Fatalf("username groups must be contiguous with case-sensitive identity: %q", users)
	}
}

func TestReportEvidenceCancellationReleasesConnection(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "cancel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.db.SetMaxOpenConns(1)
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		if err := st.InsertEvent(&models.Event{TS: now, SrcIP: "8.8.8.8", Source: models.SourceJournal,
			ActorID: "journal:8.8.8.8", Kind: models.KindFailedPass, Username: "root"}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := 0
	err = st.IterateReportEvidence(ctx, []string{"8.8.8.8"}, now.Add(-time.Hour), now, now, func(*ReportEvidenceRow) {
		seen++
		cancel()
	})
	if !errors.Is(err, context.Canceled) || seen != 1 {
		t.Fatalf("cancel after first row: seen=%d err=%v", seen, err)
	}
	probe, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := st.db.PingContext(probe); err != nil {
		t.Fatalf("reader did not release sole connection: %v", err)
	}
	seen = 0
	err = st.IterateReportEvidence(ctx, []string{"8.8.8.8"}, now.Add(-time.Hour), now, now, func(*ReportEvidenceRow) { seen++ })
	if !errors.Is(err, context.Canceled) || seen != 0 {
		t.Fatalf("already cancelled scan: seen=%d err=%v", seen, err)
	}
}

func TestReportEvidenceBulkMatchesIndividualExactWindows(t *testing.T) {
	st := newTestStore(t, "report-grouped.db")
	now := time.Date(2026, 11, 24, 12, 0, 0, 123456789, time.UTC)
	since, recent := now.Add(-ReportPoolMaxAge), now.Add(-RecentRateWindow)
	ips := make([]string, 0, 20)
	for i := range 20 {
		ip := fmt.Sprintf("192.0.2.%d", i)
		ips = append(ips, ip)
		for _, e := range []models.Event{
			{TS: since, Source: models.SourceCowrie, Kind: models.KindFailedPass, Username: "root", SSHClient: "first banner"},
			{TS: recent, Source: models.SourceCowrie, Kind: models.KindFailedPass, Username: "root", SSHClient: "first banner"},
			{TS: now, Source: models.SourceCowrie, Kind: models.KindFailedPass, Username: "Root", SSHClient: "different banner"},
			{TS: now.Add(time.Nanosecond), Source: models.SourceCowrie, Kind: models.KindFailedPass, Username: "outside window"},
			{TS: recent, Source: models.SourceJournal, Kind: models.KindInvalidUser, Username: "root"},
		} {
			e.SrcIP, e.ActorID = ip, "fixture"
			if err := st.InsertEvent(&e); err != nil {
				t.Fatal(err)
			}
		}
		legacy := recent.Add(-time.Nanosecond).In(time.FixedZone("plus-14", 14*60*60)).Format(time.RFC3339Nano)
		if _, err := st.db.Exec(`INSERT INTO events(ts,source,kind,actor_id,src_ip,username) VALUES(?,?,?,?,?,?)`, legacy, models.SourceJournal, models.KindFailedPass, "fixture", ip, "root"); err != nil {
			t.Fatal(err)
		}
	}
	fold := func(rows []string, out map[string][]ReportEvidenceRow) {
		t.Helper()
		if err := st.IterateReportEvidence(t.Context(), rows, since, recent, now, func(r *ReportEvidenceRow) { out[r.Event.SrcIP] = append(out[r.Event.SrcIP], *r) }); err != nil {
			t.Fatal(err)
		}
	}
	bulk, individual := make(map[string][]ReportEvidenceRow), make(map[string][]ReportEvidenceRow)
	fold(ips, bulk)
	for _, ip := range ips {
		fold([]string{ip}, individual)
		got := bulk[ip]
		if len(got) != 3 || got[0].Event.Source != models.SourceJournal || got[0].Count != 2 || got[0].RecentCount != 1 ||
			!got[0].First.Equal(recent.Add(-time.Nanosecond)) || !got[0].Last.Equal(recent) ||
			got[1].Event.Username != "Root" || got[2].Count != 2 || got[2].RecentCount != 1 ||
			!got[2].First.Equal(since) || got[1].Event.ID <= got[2].Event.ID {
			t.Fatalf("incorrect exact grouping for %s: %+v", ip, got)
		}
	}
	if !reflect.DeepEqual(bulk, individual) {
		t.Fatal("time and IP access paths disagree")
	}
}

func BenchmarkReportEvidenceColdCorpus(b *testing.B) {
	st, err := Open(filepath.Join(b.TempDir(), "evidence.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { st.Close() })
	now := time.Now()
	events := make([]*models.Event, 0, 64*250)
	ips := make([]string, 0, 64)
	for i := range 64 {
		ip := fmt.Sprintf("192.0.2.%d", i)
		ips = append(ips, ip)
		for j := range 250 {
			ts := now.Add(-time.Duration(j) * time.Hour)
			events = append(events, &models.Event{TS: ts, SrcIP: ip, Source: models.SourceCowrie, ActorID: "fixture",
				Kind: models.KindFailedPass, Username: []string{"root", "admin", "postgres", "oracle"}[j%4]})
		}
	}
	if err := st.AppendEventsAndUpsertActorsAgg(events, nil); err != nil {
		b.Fatal(err)
	}
	since, recent := now.Add(-ReportPoolMaxAge), now.Add(-RecentRateWindow)
	want := len(ips) * 169
	b.Run("legacy_rows_by_ip", func(b *testing.B) {
		args := make([]any, 0, len(ips)+2)
		params := make([]string, len(ips))
		for i, ip := range ips {
			args = append(args, ip)
			params[i] = "?"
		}
		args = append(args, formatFixedUTC(since), formatFixedUTC(now))
		for b.Loop() {
			rows, err := st.db.QueryContext(b.Context(), `SELECT id,ts,src_ip,source,kind,COALESCE(username,''),COALESCE(ssh_client,''),COALESCE(command,''),COALESCE(sha256,'')
FROM events INDEXED BY idx_events_ip WHERE src_ip IN (`+strings.Join(params, ",")+`) AND source IN ('journal','cowrie') AND actor_id<>''
AND `+reportEvidenceTime+` BETWEEN ? AND ? ORDER BY src_ip,source DESC,COALESCE(username,'') COLLATE BINARY,id`, args...)
			if err != nil {
				b.Fatal(err)
			}
			n := 0
			var e models.Event
			for rows.Next() {
				var ts string
				if err := rows.Scan(&e.ID, &ts, &e.SrcIP, &e.Source, &e.Kind, &e.Username, &e.SSHClient, &e.Command, &e.SHA256); err != nil {
					rows.Close()
					b.Fatal(err)
				}
				e.TS, err = parseTime(ts)
				if err != nil {
					rows.Close()
					b.Fatal(err)
				}
				n++
			}
			err = rows.Err()
			rows.Close()
			if err != nil || n != want {
				b.Fatalf("legacy count=%d want=%d err=%v", n, want, err)
			}
		}
	})
	b.Run("grouped_by_time", func(b *testing.B) {
		for b.Loop() {
			n := 0
			err := st.IterateReportEvidence(b.Context(), ips, since, recent, now, func(r *ReportEvidenceRow) { n += r.Count })
			if err != nil || n != want {
				b.Fatalf("grouped count=%d want=%d err=%v", n, want, err)
			}
		}
	})
}
