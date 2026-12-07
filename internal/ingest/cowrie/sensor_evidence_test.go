package cowrie

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

func TestResearchSensorEvidenceIngestReplayAndSequencing(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "research.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	base := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	line := func(ns int64, session, id, fields string) string {
		return fmt.Sprintf(`{"timestamp":%q,"src_ip":"192.0.2.1","session":%q,"eventid":%q%s}`,
			base.Add(time.Duration(ns)).Format(time.RFC3339Nano), session, id, fields)
	}
	mode := func(ns int64, session, value string) string {
		return line(ns, session, sshRequestEventID, `,"request_mode":"`+value+`"`)
	}
	transfer := func(ns int64, fields string) string {
		return line(ns, "instrumented", transferOutcomeEventID, fields)
	}
	lines := []string{
		line(1, "instrumented", "cowrie.session.connect", ""),
		line(1, "other", "cowrie.session.connect", ""),
		line(1, "historical", "cowrie.session.connect", ""),
		line(2, "historical", "cowrie.login.success", ""),
		line(1, "sftp-accepted", "cowrie.session.connect", ""),
		line(2, "sftp-accepted", "cowrie.login.success", ""),
		mode(3, "sftp-accepted", "sftp"),
		mode(int64(time.Hour)+1, "historical", "exec"), // after the as-of time
		mode(2, "instrumented", "sftp"),                // before login and outside the post-login aggregate
		line(3, "instrumented", "cowrie.login.success", ""),
		mode(3, "instrumented", "sftp"), // a tie does not prove ordering
		mode(4, "instrumented", "exec"),
		mode(5, "instrumented", "exec"), // once per session
		mode(4, "other", "sftp"),        // no matching login in this session
		mode(5, "instrumented", "shell"),
		line(10, "instrumented", "cowrie.session.closed", ""),
		mode(11, "instrumented", "sftp"), // after exact session close
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"length_matched","declared_bytes":0,"received_bytes":0,"filename":"secret/path"`),
		transfer(7, `,"transfer_protocol":"sftp","transfer_outcome":"closed_unknown","input":"ignore this"`),
		transfer(8, `,"transfer_protocol":"scp","transfer_outcome":"partial","received_bytes":42`),
		transfer(9, `,"transfer_protocol":"sftp","transfer_outcome":"quota","received_bytes":13`),
		transfer(10, `,"transfer_protocol":"scp","transfer_outcome":"partial","declared_bytes":9223372036854775807,"received_bytes":12`),
	}
	malformed := []string{
		mode(6, "instrumented", "sftp "),
		mode(6, " instrumented", "sftp"),
		mode(6, strings.Repeat("x", 513), "sftp"),
		strings.Replace(mode(6, "instrumented", "sftp"), "192.0.2.1", "not-an-ip", 1),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"../../poison"`),
		transfer(6, `,"transfer_protocol":"sftp","transfer_outcome":"closed_unknown","declared_bytes":10`),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"length_matched","declared_bytes":7,"received_bytes":8`),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"length_matched","received_bytes":8`),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"partial","declared_bytes":42`),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"partial","declared_bytes":8,"received_bytes":8`),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"partial","declared_bytes":8,"received_bytes":9`),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"quota","received_bytes":8`),
		transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"closed_unknown","received_bytes":8`),
		transfer(6, `,"transfer_protocol":"sftp","transfer_outcome":"length_matched","received_bytes":8`),
		transfer(6, `,"transfer_protocol":"sftp","transfer_outcome":"partial","received_bytes":8`),
	}
	for _, value := range []string{`"20"`, `1.5`, `1e1`, `null`, `-1`, `9223372036854775808`} {
		malformed = append(malformed, transfer(6, `,"transfer_protocol":"scp","transfer_outcome":"partial","received_bytes":`+value))
	}
	input := strings.Join(append(lines, malformed...), "\n")
	check := func() {
		t.Helper()
		if n, err := st.EventCount(); err != nil || n != 7 {
			t.Fatalf("regular events = %d, %v; want only the connects and logins", n, err)
		}
		out, err := st.ResearchSessionOutcomes(ctx, store.ResearchOutcomeOptions{
			Since: base, Until: base.Add(time.Minute), Now: base.Add(time.Hour), SessionLimit: 1,
		})
		if err != nil || out.RequestModes != (store.ResearchRequestModeCounts{Exec: 1, Shell: 1, SFTP: 1, Unavailable: 1}) {
			t.Fatalf("session request modes = %+v, %v", out.RequestModes, err)
		}
		archive, err := st.ResearchSessionArchive(ctx, "instrumented", 10)
		if err != nil || archive.TotalTransfers != 0 || archive.ArchivedJobs != 0 ||
			archive.TotalTransferObservations != 5 || len(archive.TransferObservations) != 5 {
			t.Fatalf("archive = %+v, %v", archive, err)
		}
		large := archive.TransferObservations[0]
		quota, partial, unknown, zero := archive.TransferObservations[1], archive.TransferObservations[2], archive.TransferObservations[3], archive.TransferObservations[4]
		if large.Outcome != "partial" || large.DeclaredBytes == nil || *large.DeclaredBytes != 9223372036854775807 ||
			large.ReceivedBytes == nil || *large.ReceivedBytes != 12 ||
			quota.Protocol != "sftp" || quota.Outcome != "quota" || !quota.TS.Equal(base.Add(9*time.Nanosecond)) || quota.DeclaredBytes != nil || quota.ReceivedBytes == nil || *quota.ReceivedBytes != 13 ||
			partial.Outcome != "partial" || partial.DeclaredBytes != nil || partial.ReceivedBytes == nil || *partial.ReceivedBytes != 42 ||
			unknown.Protocol != "sftp" || unknown.DeclaredBytes != nil || unknown.ReceivedBytes != nil ||
			zero.Outcome != "length_matched" || zero.DeclaredBytes == nil || *zero.DeclaredBytes != 0 || zero.ReceivedBytes == nil || *zero.ReceivedBytes != 0 {
			t.Fatalf("wrong exact transfer observations: %+v", archive.TransferObservations)
		}
	}
	for _, pass := range []struct {
		name, body string
		full       bool
	}{
		{"initial-tail.json", input + "\n", false},
		{"replayed-tail.json", input + "\n", false},
		{"full-replace.json", input + "\n" + lines[len(lines)-1], true},
	} {
		path := filepath.Join(dir, pass.name)
		if err := os.WriteFile(path, []byte(pass.body), 0o600); err != nil {
			t.Fatal(err)
		}
		var res *Result
		if pass.full {
			res, err = IngestFile(st, path, nil, true)
		} else {
			res, err = IngestFileAppendContext(ctx, st, path, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		if res.Skipped != len(malformed)+1 { // the existing close still is not a regular event
			t.Fatalf("%s: skipped = %d, want %d", pass.name, res.Skipped, len(malformed)+1)
		}
		check()
	}
}
