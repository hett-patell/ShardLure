package cowrie

import (
	"fmt"
	"os"
	"testing"

	"github.com/networkshard/shardlure/pkg/models"
)

func rotationConnect(session string) string {
	return fmt.Sprintf(`{"eventid":"cowrie.session.connect","timestamp":"2026-12-12T12:00:00Z","src_ip":"192.0.2.4","session":"%s"}`, session)
}

func TestAppendShortCopytruncateRecoversTailAndReplacement(t *testing.T) {
	for _, tc := range []struct{ name, old, new string }{
		{"same-size", "old-1", "new-1"}, {"shorter", "old-longer", "new"}, {"regrown", "old", "new-longer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestStore(t)
			defer st.Close()
			path := writeTempCowrieLog(t, rotationConnect(tc.old))
			if _, err := IngestFileAppend(st, path, nil); err != nil {
				t.Fatal(err)
			}
			appendLine(t, path, rotationConnect("last-old"))
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path+".2026-12-12", contents, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(rotationConnect(tc.new)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, err := IngestFileAppend(st, path, nil); err != nil {
					t.Fatal(err)
				}
			}
			events, err := st.EventsBySource(models.SourceCowrie)
			if err != nil {
				t.Fatal(err)
			}
			counts := map[string]int{}
			for _, e := range events {
				counts[e.SessionID]++
			}
			if len(events) != 3 || counts[tc.old] != 1 || counts["last-old"] != 1 || counts[tc.new] != 1 {
				t.Fatalf("sessions = %v, want each old/late-old/new exactly once", counts)
			}
		})
	}
}

func TestAppendShortGrowthDoesNotBackfillUnrelatedSibling(t *testing.T) {
	st := openTestStore(t)
	defer st.Close()
	path := writeTempCowrieLog(t, rotationConnect("first"))
	if _, err := IngestFileAppend(st, path, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".2026-12-11", []byte(rotationConnect("sibling")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		appendLine(t, path, rotationConnect(fmt.Sprint(i)))
		if _, err := IngestFileAppend(st, path, nil); err != nil {
			t.Fatal(err)
		}
	}
	events, err := st.EventsBySource(models.SourceCowrie)
	if err != nil || len(events) != 7 {
		t.Fatalf("events=%d err=%v; normal growth should not backfill sibling", len(events), err)
	}
}
