package journal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// Use the real reader and file writer when installed. Only the journal directory
// is redirected: no host journal, service, network, or privileged write is used.
func TestSystemdJournalSeedFollowAndReimport(t *testing.T) {
	reader, err := exec.LookPath("journalctl")
	if err != nil {
		t.Skip("requires journalctl")
	}
	writer, err := exec.LookPath("systemd-journal-remote")
	if err != nil {
		writer = "/usr/lib/systemd/systemd-journal-remote"
		if _, err := os.Stat(writer); os.IsNotExist(err) {
			t.Skip("requires systemd-journal-remote to write an offline journal")
		}
	}
	dir := t.TempDir()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte("#!/bin/sh\nexec \"$REAL_JOURNALCTL\" --directory=\"$OFFLINE_JOURNAL\" \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REAL_JOURNALCTL", reader)
	t.Setenv("OFFLINE_JOURNAL", dir)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	const unit = "shardlure-fixture.service"
	base := time.Now().Add(-time.Minute).Unix()
	appendRecords := func(first, last int) {
		t.Helper()
		var records strings.Builder
		for i := first; i <= last; i++ {
			fmt.Fprintf(&records, "__REALTIME_TIMESTAMP=%d000000\n__MONOTONIC_TIMESTAMP=%d000000\n_BOOT_ID=abcdef0123456789abcdef0123456789\n_MACHINE_ID=ba9876543210fedcba9876543210fedc\n_HOSTNAME=fixture\n_SYSTEMD_UNIT=%s\nSYSLOG_IDENTIFIER=sshd\n_PID=17\nMESSAGE=Failed password for demo from 192.0.2.1 port %d ssh2\n\n", base+int64(i), i+1, unit, 10000+i)
		}
		cmd := exec.CommandContext(t.Context(), writer, "--split-mode=none", "--output="+filepath.Join(dir, "fixture.journal"), "-")
		cmd.Stdin = strings.NewReader(records.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("offline journal writer: %v: %s", err, out)
		}
	}
	st := openJournalTailTestStore(t)
	appendRecords(0, 0)
	if err := Seed(t.Context(), st, unit, nil); err != nil {
		t.Fatal(err)
	}
	// More than the implicit ten-line tail. All arrive while no follower exists.
	const backlog = 15
	appendRecords(1, backlog)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	committed := 0
	st.SetIngestObserver(func(_ models.Source, n int, _ error) {
		committed += n
		if committed == backlog {
			cancel()
		}
	})
	err = TailFollow(ctx, st, unit, nil)
	if !errors.Is(err, context.Canceled) || committed != backlog {
		t.Fatalf("follow after the seed: committed=%d want=%d err=%v", committed, backlog, err)
	}
	res, err := IngestJournalctlContext(t.Context(), st, unit, "30 days ago", nil, false)
	if err != nil || res.Events != 0 || res.Duplicates != backlog+1 {
		t.Fatalf("native reimport doubled structured records: result=%+v err=%v", res, err)
	}
	a, err := st.GetActor("journal:192.0.2.1")
	if err != nil || a == nil || a.EventCount != backlog+1 {
		t.Fatalf("actor after handoff and replay: %+v err=%v", a, err)
	}
}
