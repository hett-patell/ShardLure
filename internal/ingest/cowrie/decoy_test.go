package cowrie

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

func TestResearchDecoyParseReaderStaysOutOfEvents(t *testing.T) {
	input := strings.Join([]string{
		`{"eventid":"cowrie.shardlure.decoy_file","timestamp":"2026-11-04T10:00:00.000000Z","src_ip":"192.0.2.10","session":"s1","decoy_asset":"opt_app_env","decoy_mode":"read","input":"cat /opt/app/.env"}`,
		`{"eventid":"cowrie.shardlure.decoy_file","timestamp":"2026-11-04T10:00:01.000000Z","src_ip":"192.0.2.10","session":"s1","decoy_asset":"undeclared","decoy_mode":"read"}`,
		`{"eventid":"cowrie.shardlure.decoy_file","timestamp":"2026-11-04T10:00:02.000000Z","src_ip":"192.0.2.10","session":"s1","decoy_asset":"opt_app_env","decoy_mode":"execute"}`,
		`{"eventid":"cowrie.login.failed","timestamp":"2026-11-04T10:00:03.000000Z","src_ip":"192.0.2.10","session":"s1","username":"root"}`,
	}, "\n") + "\n"

	events, skipped, _, bindings, err := parseReader(strings.NewReader(input), false)
	if err != nil {
		t.Fatalf("parseReader: %v", err)
	}
	if len(events) != 1 || events[0].Kind != "failed_password" {
		t.Fatalf("events = %+v, want only the login event", events)
	}
	if skipped != 0 {
		t.Fatalf("skipped = %d, want decoy side events not counted as skipped", skipped)
	}
	if len(bindings.decoys) != 1 {
		t.Fatalf("decoy bindings = %d, want only the declared valid event", len(bindings.decoys))
	}
	got := bindings.decoys[0]
	if got.AssetID != "opt_app_env" || got.Evidence != store.DecoyEvidenceEmulatedRead ||
		got.SessionID != "s1" || got.SrcIP != "192.0.2.10" || got.TS.IsZero() {
		t.Fatalf("decoy observation = %+v", got)
	}
}

func TestResearchDecoyIngestFileAppend(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "decoy-ingest.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	path := filepath.Join(t.TempDir(), "cowrie.json")
	base := time.Now().UTC().Add(-time.Minute)
	line := func(at time.Time, mode, asset string) string {
		return `{"eventid":"cowrie.shardlure.decoy_file","timestamp":"` + at.Format(time.RFC3339Nano) +
			`","src_ip":"192.0.2.20","session":"s1","decoy_asset":"` + asset + `","decoy_mode":"` + mode + `"}`
	}
	content := strings.Join([]string{
		`{"eventid":"cowrie.session.connect","timestamp":"` + base.Format(time.RFC3339Nano) + `","src_ip":"192.0.2.20","session":"s1"}`,
		line(base.Add(time.Second), "read", "opt_app_env"),
		line(base.Add(2*time.Second), "transfer", "opt_app_env"),
		// Same typed event repeated (log replay/duplicate write) is deduped.
		line(base.Add(time.Second), "read", "opt_app_env"),
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := IngestFileAppend(st, path, nil)
	if err != nil {
		t.Fatalf("IngestFileAppend: %v", err)
	}
	if res.Events != 1 {
		t.Fatalf("event count = %d, want only the connect event", res.Events)
	}
	if n, err := st.EventCount(); err != nil || n != 1 {
		t.Fatalf("EventCount = %d, %v; decoy lines must not become events", n, err)
	}

	evidence, err := st.DecoyEvidenceBetween(context.Background(), base.Add(-time.Minute), base.Add(time.Hour), 20)
	if err != nil {
		t.Fatalf("DecoyEvidenceBetween: %v", err)
	}
	if evidence.Total != 2 || evidence.Sessions != 1 || len(evidence.Observations) != 2 {
		t.Fatalf("decoy evidence = %+v, want two distinct events in one session", evidence)
	}
	if evidence.Observations[0].Evidence != store.DecoyEvidenceObservedTransfer ||
		evidence.Observations[1].Evidence != store.DecoyEvidenceEmulatedRead {
		t.Fatalf("evidence classes = %+v", evidence.Observations)
	}

	// A later append is read incrementally and remains a side channel.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line(base.Add(3*time.Second), "denied", "root_bash_history") + "\n"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := IngestFileAppend(st, path, nil); err != nil {
		t.Fatalf("second IngestFileAppend: %v", err)
	}
	evidence, err = st.DecoyEvidenceBetween(context.Background(), base.Add(-time.Minute), base.Add(time.Hour), 20)
	if err != nil {
		t.Fatalf("DecoyEvidenceBetween after append: %v", err)
	}
	if evidence.Total != 3 {
		t.Fatalf("decoy total after append = %d, want 3", evidence.Total)
	}
}

func TestResearchDecoyIngestDropsInvalidEvents(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "decoy-invalid-ingest.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	path := filepath.Join(t.TempDir(), "cowrie.json")
	base := time.Now().UTC().Add(-time.Minute)
	lines := []string{
		// Not an allowlisted asset ID.
		`{"eventid":"cowrie.shardlure.decoy_file","timestamp":"` + base.Format(time.RFC3339Nano) + `","src_ip":"192.0.2.21","session":"s1","decoy_asset":"../etc/passwd","decoy_mode":"read"}`,
		// Not an accepted evidence mode.
		`{"eventid":"cowrie.shardlure.decoy_file","timestamp":"` + base.Format(time.RFC3339Nano) + `","src_ip":"192.0.2.21","session":"s1","decoy_asset":"opt_app_env","decoy_mode":"execute"}`,
		// Unauthenticated: no session.
		`{"eventid":"cowrie.shardlure.decoy_file","timestamp":"` + base.Format(time.RFC3339Nano) + `","src_ip":"192.0.2.21","decoy_asset":"opt_app_env","decoy_mode":"read"}`,
		// Unauthenticated: no source address.
		`{"eventid":"cowrie.shardlure.decoy_file","timestamp":"` + base.Format(time.RFC3339Nano) + `","session":"s1","decoy_asset":"opt_app_env","decoy_mode":"read"}`,
		`{"eventid":"cowrie.session.connect","timestamp":"` + base.Format(time.RFC3339Nano) + `","src_ip":"192.0.2.21","session":"s1"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := IngestFileAppend(st, path, nil); err != nil {
		t.Fatalf("IngestFileAppend: %v", err)
	}
	evidence, err := st.DecoyEvidenceBetween(context.Background(), base.Add(-time.Minute), base.Add(time.Hour), 20)
	if err != nil {
		t.Fatalf("DecoyEvidenceBetween: %v", err)
	}
	if evidence.Total != 0 {
		t.Fatalf("invalid decoy events persisted: %+v", evidence.Observations)
	}
}
