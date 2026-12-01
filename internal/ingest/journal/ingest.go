package journal

import (
	"bufio"
	"context"
	"io"
	"os"
	"strings"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/netmatch"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

type Result struct {
	Events       int
	Actors       int
	SkippedAdmin int
	SkippedLines int
	Duplicates   int
}

func IngestFile(st *store.Store, path string, adminIPs []string, replace bool) (*Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if !replace {
		p := newJournalPage(st, adminIPs, true)
		if err := p.readShort(context.Background(), f, nil); err != nil {
			return nil, err
		}
		return &p.result, p.flush(context.Background())
	}
	events, skippedLines, err := parseReaderCounting(f)
	if err != nil {
		return nil, err
	}

	res, err := replaceJournal(st, events, adminIPs)
	if res != nil {
		res.SkippedLines = skippedLines
	}
	return res, err
}

// parseReaderCounting parses journal lines and returns (events, malformedLineCount, err).
// A "malformed" line is non-empty and does not match any sshd regex we care about.
func parseReaderCounting(r io.Reader) ([]*models.Event, int, error) {
	var events []*models.Event
	var skipped int
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		if e, ok := ParseLine(line); ok {
			events = append(events, e)
			continue
		}
		// Only count lines that look like sshd traffic but failed to parse;
		// random unrelated journal lines aren't "skipped" telemetry.
		if looksLikeSSHD(line) {
			skipped++
		}
	}
	return events, skipped, sc.Err()
}

func looksLikeSSHD(line string) bool {
	for _, marker := range []string{"sshd[", "sshd-session[", "sshd-auth[", "Invalid user", "Failed password", "Failed publickey", "Accepted "} {
		if strings.Contains(line, marker) {
			return true
		}
	}
	return false
}

// Explicit replace intentionally holds the input until parsing and the child
// process succeed: replacing the entire source is one atomic operation.
func replaceJournal(st *store.Store, events []*models.Event, adminIPs []string) (*Result, error) {
	admin := actor.AdminSet(adminIPs)
	res := &Result{}
	stored := events[:0]
	collector := actor.NewJournalCollector(admin)
	for _, e := range events {
		if prepareEvent(e, admin) {
			stored = append(stored, e)
			if e.ActorID != "" {
				collector.Add(e)
			}
		} else {
			res.SkippedAdmin++
		}
	}
	actors := collector.Finalize()
	if err := st.ReplaceSourceEventsAndActorsAgg(models.SourceJournal, stored, actors); err != nil {
		return nil, err
	}
	res.Events, res.Actors = len(stored), len(actors)
	return res, nil
}

func prepareEvent(e *models.Event, admin *netmatch.Set) bool {
	e.ActorID = ""
	e.ID = 0 // ingestion marks only this pass's committed inserts
	if e.Kind == models.KindAccepted {
		return !admin.Has(e.SrcIP)
	}
	if e.SrcIP != "" && !admin.Has(e.SrcIP) {
		e.ActorID = actor.JournalActorID(e.SrcIP)
	}
	return true
}

const journalLineLimit = 1 << 20
const journalPageSize = 500

type journalPage struct {
	st             *store.Store
	admin          *netmatch.Set
	actors         map[string]struct{} // CLI result only; daemon memory is independent of history
	result         Result
	pending        []*models.Event
	position       store.IngestState
	records, bytes int
	replayingShort bool
}

func newJournalPage(st *store.Store, adminIPs []string, countActors bool) *journalPage {
	p := &journalPage{st: st, admin: actor.AdminSet(adminIPs)}
	if countActors {
		p.actors = make(map[string]struct{})
	}
	return p
}

func (p *journalPage) add(ctx context.Context, e *models.Event, size int, pos store.IngestState) error {
	if p.records > 0 && p.bytes+size > journalLineLimit {
		if err := p.flush(ctx); err != nil {
			return err
		}
	}
	if e != nil {
		if prepareEvent(e, p.admin) {
			p.pending = append(p.pending, e)
		} else {
			p.result.SkippedAdmin++
		}
	}
	p.records++
	p.bytes += size
	p.position = pos
	if p.records == journalPageSize || p.bytes >= journalLineLimit {
		return p.flush(ctx)
	}
	return nil
}

// Native short-iso can replay an entire existing history on upgrade. Keep
// the duplicate-only path read-only and bound memory to this input page, even
// if the database contains many unrelated records in one of these seconds.
func (p *journalPage) removeStored(ctx context.Context) error {
	keys := make([]string, len(p.pending))
	ids := make([]store.EventIdentity, len(p.pending))
	want := make(map[store.EventIdentity]bool, len(p.pending))
	for i, e := range p.pending {
		keys[i] = store.CanonicalEventTime(e.TS)
		ids[i] = store.EventIdentity{TS: keys[i], Kind: e.Kind, SrcIP: e.SrcIP, SrcPort: e.SrcPort, Username: e.Username, Raw: e.Raw}
		want[ids[i]] = true
	}
	if err := p.st.IterateEventIdentitiesByTS(ctx, models.SourceJournal, keys, func(id store.EventIdentity) { delete(want, id) }); err != nil {
		return err
	}
	fresh := p.pending[:0]
	for i, id := range ids {
		if want[id] {
			fresh = append(fresh, p.pending[i])
			delete(want, id)
		}
	}
	p.result.Duplicates += len(p.pending) - len(fresh)
	clear(p.pending[len(fresh):])
	p.pending = fresh
	return nil
}

func (p *journalPage) flush(ctx context.Context) error {
	if p.replayingShort && len(p.pending) > 0 {
		if err := p.removeStored(ctx); err != nil {
			return err
		}
	}
	var checkpoint *store.IngestState
	if p.position.HeadSig != "" {
		checkpoint = &p.position
	}
	if len(p.pending) > 0 || checkpoint != nil {
		n, err := p.st.AppendJournalPage(ctx, p.pending, checkpoint)
		if err != nil {
			return err
		}
		p.result.Events += n
		p.result.Duplicates += len(p.pending) - n
		if p.actors != nil {
			for _, e := range p.pending {
				if e.ID != 0 && e.ActorID != "" {
					p.actors[e.ActorID] = struct{}{}
				}
			}
			p.result.Actors = len(p.actors)
		}
	}
	clear(p.pending)
	p.pending = p.pending[:0]
	p.bytes, p.records = 0, 0
	p.position = store.IngestState{}
	return nil
}

// The first upgraded seed reads native short-iso to match the exact Raw
// identity of retained events. Only journalctl's own EOF cursor is trusted.
func (p *journalPage) readShort(ctx context.Context, r io.Reader, trailer *store.IngestState) error {
	p.replayingShort = true
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), journalLineLimit)
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := sc.Text()
		if trailer != nil {
			if cursor, ok := strings.CutPrefix(line, "-- cursor: "); ok {
				trailer.HeadSig = cursor
				continue
			}
			trailer.HeadSig = "" // only the final line can be a cursor
		}
		e, ok := ParseLine(line)
		if !ok {
			if looksLikeSSHD(line) {
				p.result.SkippedLines++
			}
			continue
		}
		if err := p.add(ctx, e, len(line), store.IngestState{}); err != nil {
			return err
		}
	}
	return sc.Err()
}
