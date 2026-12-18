package journal

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func TailFollow(ctx context.Context, st *store.Store, unit string, adminIPs []string) error {
	return TailFollowObserved(ctx, st, unit, adminIPs, nil)
}

func TailFollowObserved(ctx context.Context, st *store.Store, unit string, adminIPs []string, heartbeat func()) error {
	if unit == "" {
		unit = "ssh"
	}
	pos, _, err := st.GetIngestState(ctx, models.SourceJournal, "journalctl:"+unit)
	if err != nil {
		return err
	}
	return resumeJournal(ctx, st, unit, adminIPs, pos, true, heartbeat)
}

var errCursorGone = errors.New("saved journal cursor no longer present")

func resumeJournal(ctx context.Context, st *store.Store, unit string, adminIPs []string, pos store.IngestState, follow bool, heartbeat func()) error {
	replay := func(start, expected string) (bool, error) {
		// Keep journalctl's JSON field-size limit enabled. A field omitted as
		// null still has a receipt time and cursor and cannot prevent the
		// collector from moving on to later records.
		args := []string{"-u", unit, "-o", "json", "--no-pager", "--quiet",
			"--output-fields=MESSAGE,_HOSTNAME,SYSLOG_IDENTIFIER,_COMM,_PID,SYSLOG_PID,_SOURCE_REALTIME_TIMESTAMP", start}
		if follow {
			// Without --no-tail, -f defaults to just ten records, including
			// when entries accumulated between the seed and the follow's open.
			args = append(args, "--no-tail", "--follow")
		}
		p := newJournalPage(st, adminIPs, false)
		readAny := false
		err := runJournal(ctx, args, func(r io.Reader) error {
			stop := func() {}
			if heartbeat != nil {
				r, stop = observeJournalReads(ctx, r, heartbeat)
			}
			defer stop()
			sc := bufio.NewScanner(r)
			sc.Buffer(make([]byte, 64<<10), journalLineLimit)
			for sc.Scan() {
				if err := ctx.Err(); err != nil {
					return err
				}
				entry, e, err := decodeJournalRecord(sc.Bytes(), pos.Path)
				if err != nil {
					return err
				}
				if !readAny && expected != "" {
					// Seek inclusively: journald may position at a nearby entry
					// when the original has been vacuumed. Skip only an exact
					// match, never the first surviving event.
					if entry.HeadSig != expected {
						return errCursorGone
					}
					readAny = true
					continue
				}
				readAny = true
				if !follow {
					if err := p.add(ctx, e, len(sc.Bytes()), entry); err != nil {
						return err
					}
				} else if e == nil || e.Kind == models.KindAccepted && p.admin.Has(e.SrcIP) {
					if _, err := st.AppendJournalPage(ctx, nil, &entry); err != nil {
						return err
					}
				} else if _, err := actor.SyncJournalEvent(ctx, st, e, p.admin, &entry); err != nil {
					return err
				}
			}
			return sc.Err()
		})
		if err == nil {
			err = p.flush(ctx)
		}
		return readAny, err
	}
	if pos.HeadSig != "" {
		anyRead, err := replay("--cursor="+pos.HeadSig, pos.HeadSig)
		var exit *exec.ExitError
		// A rejected/vacuumed cursor can be replayed inclusively from its
		// receipt time. Never retry a database or decoding failure as a seek.
		if err == nil || anyRead || (!errors.Is(err, errCursorGone) && !errors.As(err, &exit)) {
			return err
		}
	}
	since := "30 days ago"
	if pos.Offset > 0 {
		since = "@" + strconv.FormatInt(pos.Offset/1_000_000, 10)
	}
	_, err := replay("--since="+since, "")
	return err
}

func observeJournalReads(ctx context.Context, r io.Reader, heartbeat func()) (io.Reader, func()) {
	waiting := &atomic.Bool{}
	reader := &tailHeartbeatReader{r: r, waiting: waiting, heartbeat: heartbeat}
	watch, stop := context.WithCancel(ctx)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-watch.Done():
				return
			case <-tick.C:
				if waiting.Load() && heartbeat != nil {
					heartbeat()
				}
			}
		}
	}()
	return reader, func() { stop(); <-joined }
}

// journald may return byte arrays or multiple values for non-text fields.
// They are not textual sshd evidence and must not wedge a unit's cursor.
type journalText string

func (s *journalText) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || b[0] != '"' {
		return nil
	}
	return json.Unmarshal(b, (*string)(s))
}

func decodeJournalRecord(data []byte, path string) (store.IngestState, *models.Event, error) {
	var rec struct {
		Cursor     string      `json:"__CURSOR"`
		Realtime   string      `json:"__REALTIME_TIMESTAMP"`
		SourceTime journalText `json:"_SOURCE_REALTIME_TIMESTAMP"`
		Host       journalText `json:"_HOSTNAME"`
		Ident      journalText `json:"SYSLOG_IDENTIFIER"`
		Comm       journalText `json:"_COMM"`
		PID        journalText `json:"_PID"`
		SysPID     journalText `json:"SYSLOG_PID"`
		Message    journalText `json:"MESSAGE"`
	}
	var pos store.IngestState
	if err := json.Unmarshal(data, &rec); err != nil {
		return pos, nil, fmt.Errorf("journal record: %w", err)
	}
	us, err := strconv.ParseInt(rec.Realtime, 10, 64)
	if err != nil || us <= 0 || rec.Cursor == "" {
		return pos, nil, errors.New("journal record lacks a valid receipt time or cursor")
	}
	pos = store.IngestState{Source: models.SourceJournal, Path: path, Offset: us, HeadSig: rec.Cursor}
	ident, pid := rec.Ident, rec.PID
	if ident == "" {
		ident = rec.Comm
	}
	if pid == "" {
		pid = rec.SysPID
	}
	if (ident != "sshd" && ident != "sshd-session" && ident != "sshd-auth") || rec.Host == "" || rec.Message == "" {
		return pos, nil, nil
	}
	if ts, err := strconv.ParseInt(string(rec.SourceTime), 10, 64); err == nil && ts > 0 {
		us = ts
	}
	// Keep short-iso's seconds, local offset and prefix. A file import and
	// a journal replay of the same ordinary sshd message have the same identity.
	msg, _, _ := strings.Cut(string(rec.Message), "\n")
	line := time.UnixMicro(us).Format("2006-01-02T15:04:05-07:00") + " " + string(rec.Host) + " " + string(ident) + "[" + string(pid) + "]: " + msg
	e, _ := ParseLine(line)
	return pos, e, nil
}

type tailHeartbeatReader struct {
	r         io.Reader
	waiting   *atomic.Bool
	heartbeat func()
}

func (r *tailHeartbeatReader) Read(p []byte) (int, error) {
	r.waiting.Store(true)
	n, err := r.r.Read(p)
	r.waiting.Store(false)
	if n > 0 && r.heartbeat != nil {
		r.heartbeat()
	}
	return n, err
}
