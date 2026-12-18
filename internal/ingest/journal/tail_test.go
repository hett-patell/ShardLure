package journal

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

// Simulated journalctl exposes its cursor and the records that followed it.
func TestJournalSeedFollowHandoffAndDedup(t *testing.T) {
	st := openJournalTailTestStore(t)
	dir := t.TempDir()
	const script = `#!/bin/sh
case " $* " in
  *" --show-cursor "*) printf '%s\n' '2026-07-27T10:00:00+0000 host sshd[101]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2' '-- cursor: head-1';;
  *" --cursor=head-1 "*)
    case " $* " in *" --no-tail "*) ;; *) exit 13;; esac
    case " $* " in *" --all "*) exit 16;; esac
    echo '{"__CURSOR":"head-1","__REALTIME_TIMESTAMP":"1785146400000000"}'
    cat "$RECORDS";;
  *" --cursor=tail-4 "*) echo '{"__CURSOR":"tail-4","__REALTIME_TIMESTAMP":"1785146401000000"}';;
  *) exit 14;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	path := filepath.Join(dir, "records")
	const attack = "Failed password for root from 203.0.113.44 port 52002 ssh2"
	var data strings.Builder
	for i, encodedMessage := range []string{fmt.Sprintf("%q", attack), fmt.Sprintf("%q", attack), "null", `"unrelated sshd notice"`} {
		fmt.Fprintf(&data, `{"__CURSOR":"tail-%d","__REALTIME_TIMESTAMP":"1785146401000000","_HOSTNAME":"host","SYSLOG_IDENTIFIER":"sshd","_PID":"102","MESSAGE":%s}`+"\n", i+1, encodedMessage)
	}
	if err := os.WriteFile(path, []byte(data.String()), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECORDS", path)
	if err := Seed(t.Context(), st, "inert", nil); err != nil {
		t.Fatal(err)
	}
	if err := TailFollow(t.Context(), st, "inert", nil); err != nil {
		t.Fatal(err)
	}
	pos, ok, err := st.GetIngestState(t.Context(), models.SourceJournal, "journalctl:inert")
	if err != nil || !ok || pos.HeadSig != "tail-4" {
		t.Fatalf("last committed cursor: %+v %v", pos, err)
	}
	if err := Seed(t.Context(), st, "inert", nil); err != nil {
		t.Fatalf("restart did not resume: %v", err)
	}

	events, err := st.EventsBySource(models.SourceJournal)
	if err != nil {
		t.Fatalf("load journal events: %v", err)
	}
	if got := len(events); got != 2 {
		t.Fatalf("journal event count = %d, want 2", got)
	}
	acceptedFound := false
	for _, e := range events {
		if e.Kind != models.KindAccepted {
			continue
		}
		acceptedFound = true
		if e.ActorID != "" {
			t.Fatalf("accepted event actor ID = %q, want empty", e.ActorID)
		}
	}
	if !acceptedFound {
		t.Fatal("accepted event missing after replay")
	}

	const actorID = "journal:203.0.113.44"
	actors, err := st.ListActors(10)
	if err != nil {
		t.Fatalf("list actors: %v", err)
	}
	if len(actors) != 1 || actors[0].ID != actorID {
		t.Fatalf("actors = %+v, want only %s", actors, actorID)
	}
	a, err := st.GetActor(actorID)
	if err != nil {
		t.Fatalf("load attack actor: %v", err)
	}
	if a.EventCount != 1 {
		t.Fatalf("actor event count = %d, want 1", a.EventCount)
	}
	stats, err := st.LoadJournalIPStats(actorID, "203.0.113.44")
	if err != nil {
		t.Fatalf("load journal IP stats: %v", err)
	}
	if stats.Count != 1 {
		t.Fatalf("actor IP count = %d, want 1", stats.Count)
	}
	if got := stats.UserCounts["root"]; got != 1 {
		t.Fatalf("actor root count = %d, want 1", got)
	}
}

func TestJournalInterruptedPageResumesWithoutLosingSameSecondEvents(t *testing.T) {
	st := openJournalTailTestStore(t)
	dir := t.TempDir()
	const script = `#!/bin/sh
case " $* " in
 *" --cursor=initial "*) echo '{"__CURSOR":"initial","__REALTIME_TIMESTAMP":"1785146400000000"}'; cat "$DATA/first"; exit 1;;
 *" --cursor=c500 "*) cat "$DATA/rest";;
 *" --cursor=expired "*) echo '{"__CURSOR":"nearby","__REALTIME_TIMESTAMP":"1785146401000000"}';;
 *" --since=@1785146401 "*) cat "$DATA/rest";;
 *) exit 2;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DATA", dir)
	var all, last strings.Builder
	for i := 1; i <= 501; i++ {
		line := fmt.Sprintf(`{"__CURSOR":"c%d","__REALTIME_TIMESTAMP":"1785146401000000","_HOSTNAME":"host","SYSLOG_IDENTIFIER":"sshd","_PID":"2","MESSAGE":"Accepted publickey for test from 192.0.2.1 port %d ssh2"}`+"\n", i, i)
		all.WriteString(line)
		if i >= 500 {
			last.WriteString(line)
		}
	}
	for name, data := range map[string]string{"first": all.String(), "rest": last.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pos := store.IngestState{Path: "journalctl:inert", Source: models.SourceJournal, Offset: 1785146401000000, HeadSig: "initial"}
	if err := st.SetIngestState(pos); err != nil {
		t.Fatal(err)
	}
	if err := Seed(t.Context(), st, "inert", nil); err == nil {
		t.Fatal("failed child appeared successful")
	}
	check := func(wantCursor string, wantCount int) {
		t.Helper()
		got, ok, err := st.GetIngestState(t.Context(), models.SourceJournal, pos.Path)
		if err != nil || !ok || got.HeadSig != wantCursor {
			t.Fatalf("cursor=%q err=%v want %s", got.HeadSig, err, wantCursor)
		}
		if n, err := st.EventCount(); n != wantCount || err != nil {
			t.Fatalf("events=%d err=%v want %d", n, err, wantCount)
		}
	}
	check("c500", 500)
	if err := Seed(t.Context(), st, "inert", nil); err != nil {
		t.Fatal(err)
	}
	check("c501", 501)
	// A rejected cursor replays inclusively: both records already exist.
	pos.HeadSig = "expired"
	if err := st.SetIngestState(pos); err != nil {
		t.Fatal(err)
	}
	if err := Seed(t.Context(), st, "inert", nil); err != nil {
		t.Fatal(err)
	}
	check("c501", 501)
}

func TestJournalStructuredReplayMatchesBothNativeZoneSpellings(t *testing.T) {
	const micros = 1785146401000000
	const msg = "Failed password for root from 192.0.2.1 port 6000 ssh2"
	for _, format := range []string{"2006-01-02T15:04:05-0700", "2006-01-02T15:04:05-07:00"} {
		t.Run(format, func(t *testing.T) {
			st := openJournalTailTestStore(t)
			p := newJournalPage(st, nil, true)
			line := time.UnixMicro(micros).Format(format) + " fixture sshd[17]: " + msg
			if err := p.readShort(t.Context(), strings.NewReader(line), nil); err != nil {
				t.Fatal(err)
			}
			if err := p.flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, pid := range []int{17, 18} {
				rec := fmt.Sprintf(`{"__CURSOR":"c%d","__REALTIME_TIMESTAMP":"%d","_HOSTNAME":"fixture","SYSLOG_IDENTIFIER":"sshd","_PID":"%d","MESSAGE":%q}`, pid, micros, pid, msg)
				pos, e, err := decodeJournalRecord([]byte(rec), "journalctl:fixture")
				if err != nil || e == nil {
					t.Fatalf("decoded event=%+v err=%v", e, err)
				}
				if err := p.add(t.Context(), e, len(rec), pos); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			a, err := st.GetActor("journal:192.0.2.1")
			if err != nil || a == nil || a.EventCount != 2 || p.result.Duplicates != 1 {
				t.Fatalf("duplicate zone spelling or collapsed PID: actor=%+v result=%+v err=%v", a, p.result, err)
			}
		})
	}
}

func openJournalTailTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/tail.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return st
}
