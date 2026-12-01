package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/safefile"
	"github.com/networkshard/shardlure/internal/store"
)

// cowrieLogClosed is the minimal projection of a cowrie.log.closed
// event we need to record the sha->session binding. Cowrie writes one
// of these whenever a ttylog file is renamed to its sha256 sum.
type cowrieLogClosed struct {
	EventID   string `json:"eventid"`
	Session   string `json:"session"`
	SHA       string `json:"shasum"`
	Timestamp string `json:"timestamp"`
}

// RepairTTYIndex fills missing historical bindings once per configured log
// path. Ordinary Cowrie ingest owns all new log records. Only this worker
// updates the repair cursor; it does not gate serving or file capture.
func (r *Runner) RepairTTYIndex(ctx context.Context) error {
	path := r.cfg.Cowrie.JSONLog
	if path == "" {
		return nil
	}
	pos, _, err := r.st.GetIngestState(ctx, "capture", "cowrie-tty-index-v1:"+path)
	if err != nil {
		return safeCaptureError(err, "capture TTY index checkpoint failed")
	}
	if pos.Offset == 1 {
		return nil
	}
	root, err := safefile.OpenRoot(filepath.Dir(path))
	if errors.Is(err, safefile.ErrNotExist) {
		return nil
	}
	if err != nil {
		return safeCaptureError(err, "capture TTY index directory failed")
	}
	defer root.Close()
	base := filepath.Base(path)
	var names []string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := root.ReadNames(64)
		for _, name := range page {
			if name > pos.HeadSig && (name == base || strings.HasPrefix(name, base+".")) {
				names = append(names, name)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return safeCaptureError(err, "capture TTY index enumeration failed")
		}
	}
	sort.Strings(names)
	for i, name := range names {
		if err := indexTTYBindingsFromRoot(ctx, r.st, root, name); err != nil {
			return err
		}
		pos.HeadSig = name
		if err := r.st.SetIngestState(pos); err != nil {
			return safeCaptureError(err, "capture TTY index checkpoint failed")
		}
		if i+1 < len(names) {
			// One historical log at a time; yield to live readers/writers.
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pos.Offset = 1
	if err := r.st.SetIngestState(pos); err != nil {
		return safeCaptureError(err, "capture TTY index checkpoint failed")
	}
	return nil
}

func indexTTYBindingsFromRoot(ctx context.Context, st *store.Store, root *safefile.Root, name string) error {
	f, err := root.OpenRegular(name)
	if errors.Is(err, safefile.ErrNotExist) {
		return nil
	}
	if err != nil {
		return safeCaptureError(err, "capture TTY index access failed")
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 64<<10)
	var batch [64]store.CowrieTTYBinding
	n := 0
	flush := func() error {
		if n == 0 {
			return nil
		}
		return st.RepairCowrieTTYBindings(ctx, batch[:n])
	}
	var long []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			long = append(long[:0], line...)
			for errors.Is(err, bufio.ErrBufferFull) {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				line, err = reader.ReadSlice('\n')
				if len(long)+len(line) <= 2<<20 {
					long = append(long, line...)
				} else {
					long = long[:0]
					break
				}
			}
			if len(long) == 0 {
				for errors.Is(err, bufio.ErrBufferFull) {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					_, err = reader.ReadSlice('\n')
				}
				if err == nil {
					continue
				}
			}
			line = long
		}
		if err == io.EOF {
			if err := flush(); err != nil {
				return safeCaptureError(err, "capture TTY index recording failed")
			}
			return nil // an unterminated tail belongs to normal ingest
		}
		if err != nil {
			return safeCaptureError(err, "capture TTY index read failed")
		}
		if !bytes.Contains(line, []byte("cowrie.log.closed")) {
			continue
		}
		var rec cowrieLogClosed
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		if rec.EventID != "cowrie.log.closed" || rec.SHA == "" || rec.Session == "" {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rec.Timestamp))
		if err != nil || !looksLikeSHA256(rec.SHA) {
			continue
		}
		batch[n] = store.CowrieTTYBinding{SHA256: rec.SHA, SessionID: rec.Session, TS: ts}
		n++
		if n == len(batch) {
			if err := flush(); err != nil {
				return safeCaptureError(err, "capture TTY index recording failed")
			}
			n = 0
		}
	}
}
