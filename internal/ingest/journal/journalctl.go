package journal

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func IngestJournalctl(st *store.Store, unit string, since string, adminIPs []string, replace bool) (*Result, error) {
	return IngestJournalctlContext(context.Background(), st, unit, since, adminIPs, replace)
}

func IngestJournalctlContext(ctx context.Context, st *store.Store, unit, since string, adminIPs []string, replace bool) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if unit == "" {
		unit = "ssh"
	}
	if since == "" {
		since = "30 days ago"
	}
	args := []string{"-u", unit, "-S", since, "-o", "short-iso", "--no-pager"}
	if replace {
		var events []*models.Event
		var skipped int
		err := runJournal(ctx, args, func(r io.Reader) (err error) {
			events, skipped, err = parseReaderCounting(r)
			return err
		})
		if err != nil {
			return nil, err
		}
		res, err := replaceJournal(st, events, adminIPs)
		if res != nil {
			res.SkippedLines = skipped
		}
		return res, err
	}
	p := newJournalPage(st, adminIPs, true)
	if err := runJournal(ctx, args, func(r io.Reader) error { return p.readShort(ctx, r, nil) }); err != nil {
		return nil, err
	}
	return &p.result, p.flush(ctx)
}

// Seed catches up to a finite journal head before enabling the live workers.
// Explicit CLI imports do not consume or advance this unit's daemon position.
func Seed(ctx context.Context, st *store.Store, unit string, adminIPs []string) error {
	if unit == "" {
		unit = "ssh"
	}
	pos, ok, err := st.GetIngestState(ctx, models.SourceJournal, "journalctl:"+unit)
	if err != nil {
		return err
	}
	if ok && pos.HeadSig != "" {
		return resumeJournal(ctx, st, unit, adminIPs, pos, false, nil)
	}
	p := newJournalPage(st, adminIPs, false)
	// Conservative fallback if the first native short-iso cursor is vacuumed:
	// replay from the start of the historical seed, never from process exit time.
	pos.Offset = time.Now().Add(-30 * 24 * time.Hour).UnixMicro()
	args := []string{"-u", unit, "-S", "30 days ago", "-o", "short-iso", "--no-pager", "--show-cursor"}
	if err := runJournal(ctx, args, func(r io.Reader) error { return p.readShort(ctx, r, &pos) }); err != nil {
		return err
	}
	p.position = pos
	return p.flush(ctx)
}

func runJournal(ctx context.Context, args []string, consume func(io.Reader) error) error {
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("journalctl pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("journalctl: %w", err)
	}
	if err := consume(stdout); err != nil {
		_ = stdout.Close()
		// Never Wait on an unread full pipe or a still-running follower.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	// Always reap the child to avoid leaking it.
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return fmt.Errorf("journalctl: %w", waitErr)
	}
	return nil
}
