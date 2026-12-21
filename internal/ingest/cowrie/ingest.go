package cowrie

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/netmatch"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

type Result struct {
	// LogRead means this call opened and checked the actual source file,
	// including a valid empty file or an unchanged cursor at EOF. Missing
	// append input remains a nonfatal no-op, but is not a witnessed read.
	LogRead bool
	Events  int
	Actors  int
	Skipped int
}

type cowrieLine struct {
	EventID    string `json:"eventid"`
	Timestamp  string `json:"timestamp"`
	SrcIP      string `json:"src_ip"`
	SrcPort    any    `json:"src_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	Session    string `json:"session"`
	HASSH      string `json:"hassh"`
	SSHVersion string `json:"version"`
	Input      string `json:"input"`
	// NOTE: cowrie's "message" field is deliberately NOT decoded. It carries
	// human-readable banners ("Remote SSH version: ...", "login attempt
	// [...] failed") that would pollute Top Commands and IOC extraction if
	// anything ever fell back to it — and skipping it also avoids allocating
	// that often-sizeable string for every log line.
	URL         string `json:"url"`
	Outfile     string `json:"outfile"`
	Filename    string `json:"filename"`
	DstPath     string `json:"destfile"`
	SHA256      string `json:"shasum"`
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"type"`
	// direct-tcpip (proxy/pivot) forwarding target. Cowrie emits these on
	// cowrie.direct-tcpip.{request,data} — the address the attacker tried to
	// tunnel THROUGH the honeypot to. DstPort is `any` because cowrie encodes
	// ports inconsistently (number vs string) across event kinds, same as SrcPort.
	DstIP   string `json:"dst_ip"`
	DstPort any    `json:"dst_port"`
	// Session-enrichment side-channels (NOT surfaced as events): duration_ms
	// rides on cowrie.session.closed, arch on cowrie.session.params. Captured
	// as session-keyed bindings and joined onto the sessions view at read time.
	DurationMs any    `json:"duration_ms"`
	Arch       string `json:"arch"`
	// Optional ShardLure decoy instrumentation. These exact typed fields feed a
	// dedicated side table; they are never mapped to a models.EventKind, so a
	// decoy read cannot pollute commands, downloads, shares, or actor flags.
	DecoyAsset string `json:"decoy_asset"`
	DecoyMode  string `json:"decoy_mode"`

	RequestMode      string          `json:"request_mode"`
	TransferProtocol string          `json:"transfer_protocol"`
	TransferOutcome  string          `json:"transfer_outcome"`
	DeclaredBytes    json.RawMessage `json:"declared_bytes"`
	ReceivedBytes    json.RawMessage `json:"received_bytes"`
}

// IngestFile is the full-replace ingest: it parses the whole file and replaces
// the cowrie source's events + actors. The replace bool is retained for call-
// site symmetry with the journal ingester and is always true in practice — the
// incremental/append path is IngestFileAppend, which dedups.
func IngestFile(st *store.Store, path string, adminIPs []string, replace bool) (*Result, error) {
	_ = replace // always a full replace; see persistEvents doc comment
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Full replace of a complete static file: process a final line even if it
	// lacks a trailing newline.
	events, skipped, _, bindings, err := parseReader(f, true)
	if err != nil {
		return nil, err
	}
	if err := persistBindings(context.Background(), st, bindings); err != nil {
		return nil, err
	}
	if err := stampHASSH(st, events, bindings); err != nil {
		return nil, err
	}
	res, err := persistEvents(st, events, adminIPs)
	if res != nil {
		res.Skipped = skipped
		res.LogRead = err == nil
	}
	return res, err
}

func IngestFileAppend(st *store.Store, path string, adminIPs []string) (*Result, error) {
	return IngestFileAppendContext(context.Background(), st, path, adminIPs)
}

func IngestFileAppendContext(ctx context.Context, st *store.Store, path string, adminIPs []string) (res *Result, err error) {
	defer func() { err = cancelledFileError(ctx, err) }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := st.RepairCanonicalHASSHBatch(2000); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Result{}, nil
		}
		return nil, err
	}
	defer f.Close()
	closed := make(chan struct{})
	stopClose := context.AfterFunc(ctx, func() { defer close(closed); _ = f.Close() })
	defer func() {
		if !stopClose() {
			<-closed
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// Tie coverage to this descriptor and this completed pass, not to a
	// later stat of a path that may already have been rotated or created.
	defer func() {
		if err == nil && res != nil && fi.Mode().IsRegular() {
			res.LogRead = true
		}
	}()
	inode := fileInode(fi)

	prev, found, err := st.GetIngestState(ctx, models.SourceCowrie, path)
	if err != nil {
		return nil, err
	}

	// Snapshot only the first 512 bytes. Match against the exact prefix
	// length saved with the prior cursor, not the longer prefix now available
	// after an ordinary append.
	head := make([]byte, min(fi.Size(), int64(signatureBytes)))
	if len(head) != 0 {
		if _, err := f.ReadAt(head, 0); err != nil {
			return nil, err // changed during Stat/ReadAt; retry, don't advance
		}
	}
	startOffset := prev.Offset
	truncated := fi.Size() < prev.Offset
	changed := found && prev.Inode == inode && !matchesCheckpointHead(head, prev)
	if (found && prev.Inode != inode) || truncated || changed {
		// A shorter same-inode file is also a rotation: the old file's
		// unread tail may now exist ONLY in a rotated sibling.
		if err := BackfillRotatedLogsContext(ctx, st, path, adminIPs); err != nil {
			return nil, err
		}
		startOffset = 0
	} else if found && prev.Offset == fi.Size() {
		return &Result{}, nil
	}
	if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
		return nil, err
	}

	// Take a finite size snapshot. A line appended after Stat is read by
	// the next pass, not parsed now with its checkpoint clamped mid-record.
	reader := bufio.NewReaderSize(io.LimitReader(contextReader{ctx, f}, fi.Size()-startOffset), 256*1024)
	var previous *store.IngestState
	if found {
		previous = &prev
	}
	res = &Result{}
	countedActors := map[string]struct{}{}
	for {
		events, skipped, consumed, bindings, err := parseReaderPage(reader, false, appendPageRecords, appendPageBytes)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if err != nil {
			return res, err
		}
		headSig := checkpointHead(head, startOffset+consumed)
		if consumed == 0 && previous != nil &&
			previous.Inode == inode && previous.Offset == startOffset && previous.HeadSig == headSig {
			return res, nil // incomplete trailing line, kept for the next pass
		}

		next := store.IngestState{
			Source: models.SourceCowrie, Path: path,
			Inode: inode, Offset: startOffset + consumed, HeadSig: headSig,
		}
		fresh, err := ingestAppendPage(ctx, st, events, bindings, adminIPs, previous, next)
		if err != nil {
			return res, err
		}
		res.Events += len(fresh)
		res.Skipped += skipped
		for _, event := range fresh {
			if event.ActorID != "" {
				countedActors[event.ActorID] = struct{}{}
			}
		}
		res.Actors = len(countedActors)
		if consumed == 0 || next.Offset == fi.Size() {
			return res, nil
		}
		startOffset, previous = next.Offset, &next
	}
}

func ingestAppendPage(ctx context.Context, st *store.Store, events []*models.Event, bindings sideBindings, adminIPs []string, previous *store.IngestState, next store.IngestState) ([]*models.Event, error) {
	if err := persistBindings(ctx, st, bindings); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Stamp HASSH before clustering. If the kex crosses a page boundary,
	// reconcile the already committed session evidence exactly as on a
	// late kex in a separate poll.
	if err := stampHASSH(st, events, bindings); err != nil {
		return nil, err
	}
	if err := reconcileLateHASSH(st, bindings); err != nil {
		return nil, err
	}
	fresh, err := batchDedupCowrie(ctx, st, events)
	if err != nil {
		return nil, err
	}
	if err := syncCowrieActorsContext(ctx, st, fresh, adminIPs, previous, next); err != nil {
		return nil, err
	}
	return fresh, nil
}

// cancelledFileError reports the cancellation, not its side effect. The
// AfterFunc above closes f the moment ctx ends so a blocked read returns, which
// makes any file operation still ahead of the next ctx check (Stat, Seek, the
// head signature) fail with os.ErrClosed: "seek …/cowrie.json: file already
// closed". That error does not unwrap to context.Canceled, so a SIGTERM during
// the live seed exited 1 even once the lifecycle forgave cancellations
// (3 of 100 unfixed shutdown runs, 2026-09-30). Only ErrClosed while ctx is
// done is rewritten; every other error, and ErrClosed with ctx live, is kept.
func cancelledFileError(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil && errors.Is(err, os.ErrClosed) {
		return ctx.Err()
	}
	return err
}

// batchDedupCowrie filters events that already exist in the DB. Identity is
// a normalized tuple that includes listener and file evidence. Batches by ts
// via the shared store.IterateEventIdentitiesByTS, which owns the SQLite
// planner workaround (filter on ts only, re-apply source in Go) that
// previously lived here as one of two diverging copies.
func batchDedupCowrie(ctx context.Context, st *store.Store, candidates []*models.Event) ([]*models.Event, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	tsSet := make(map[string]struct{}, len(candidates))
	ids := make([]store.EventIdentity, len(candidates))
	want := make(map[store.EventIdentity]bool, len(candidates))
	for i, e := range candidates {
		id := store.CowrieEventIdentity(e)
		ids[i] = id
		tsSet[id.TS] = struct{}{}
		want[id] = true
	}
	tsList := make([]string, 0, len(tsSet))
	for t := range tsSet {
		tsList = append(tsList, t)
	}
	// Retain only candidate identities. An imported batch can share time
	// keys with many unrelated stored events, regardless of page size.
	if err := st.IterateEventIdentitiesByTS(ctx, models.SourceCowrie, tsList, func(id store.EventIdentity) {
		delete(want, id)
	}); err != nil {
		return nil, err
	}
	out := make([]*models.Event, 0, len(candidates))
	for i, id := range ids {
		if want[id] {
			out = append(out, candidates[i])
			delete(want, id)
		}
	}
	return out, nil
}

// persistBindings stores the side-channel bindings a parse pass produced:
// the ttylog sha->session map (so the capture pass can stamp session_id onto
// cowrie-tty artifacts) and the session->HASSH map (so a later batch's events
// for the same session can still recover the fingerprint). A failed write
// must leave the input offset unchanged so the next tick retries the binding.
func persistBindings(ctx context.Context, st *store.Store, bindings sideBindings) error {
	// Coalesce the session bindings into one batch and write them together
	// instead of taking writeMu once per binding and table. The hassh/
	// duration/arch maps are keyed by session id (merge into one row per
	// session); ttylog bindings are keyed by sha (a session can close several),
	// so each becomes its own entry carrying just the tty fields.
	batch := make([]store.SessionBinding, 0, len(bindings.hassh)+len(bindings.tty))
	byID := make(map[string]int, len(bindings.hassh))
	upsert := func(sid string) *store.SessionBinding {
		if i, ok := byID[sid]; ok {
			return &batch[i]
		}
		batch = append(batch, store.SessionBinding{SessionID: sid})
		byID[sid] = len(batch) - 1
		return &batch[len(batch)-1]
	}
	for sid, h := range bindings.hassh {
		upsert(sid).HASSH = h
	}
	for sid, ms := range bindings.duration {
		upsert(sid).DurationMs = ms
	}
	for sid, arch := range bindings.arch {
		upsert(sid).Arch = arch
	}
	for _, b := range bindings.tty {
		batch = append(batch, store.SessionBinding{
			SessionID: b.SessionID,
			TTYSHA:    b.SHA,
			TTYTS:     b.TS,
		})
	}
	// Decoy evidence is a separate typed table, not a session binding. Its
	// primary key dedups a re-read line, and a failure must leave the input
	// offset unchanged so the next tick retries.
	if len(bindings.decoys) > 0 {
		if _, err := st.RecordDecoyObservations(ctx, bindings.decoys); err != nil {
			return err
		}
	}
	if len(bindings.sensor) > 0 {
		if err := st.RecordResearchSensorObservations(ctx, bindings.sensor); err != nil {
			return err
		}
	}
	return st.RecordSessionBindings(batch)
}

// stampHASSH fills in e.HASSH for events whose own line didn't carry it.
// cowrie emits hassh only on cowrie.client.kex, so every login/command event
// arrives with HASSH="". We first apply the bindings seen in THIS parse pass
// (the common live case: kex + commands in one tail), then fall back to the
// persisted session->hassh index for sessions whose kex landed in an earlier
// batch. Without this the actor builder never sees a HASSH and clusters every
// cowrie actor by IP — defeating the cross-IP fingerprint premise.
func stampHASSH(st *store.Store, events []*models.Event, bindings sideBindings) error {
	// Which sessions still need a hassh after applying this pass's bindings?
	needLookup := map[string]struct{}{}
	for _, e := range events {
		if e == nil || e.HASSH != "" || e.SessionID == "" {
			continue
		}
		if h, ok := bindings.hassh[e.SessionID]; ok {
			e.HASSH = h
			continue
		}
		needLookup[e.SessionID] = struct{}{}
	}
	if len(needLookup) == 0 {
		return nil
	}
	ids := make([]string, 0, len(needLookup))
	for sid := range needLookup {
		ids = append(ids, sid)
	}
	persisted, err := st.HASSHForSessions(ids)
	if err != nil {
		return err
	}
	for _, e := range events {
		if e == nil || e.HASSH != "" || e.SessionID == "" {
			continue
		}
		if h, ok := persisted[e.SessionID]; ok {
			e.HASSH = h
		}
	}
	return nil
}

// reconcileLateHASSH must succeed before advancing the file offset. Retrying
// a binding is safe: the store transfers only noncanonical session rows.
func reconcileLateHASSH(st *store.Store, bindings sideBindings) error {
	for sid, hassh := range bindings.hassh {
		if err := reconcileSession(st, sid, hassh); err != nil {
			return fmt.Errorf("reconcile late HASSH: %w", err)
		}
	}
	return nil
}

// BackfillRotatedLogs ingests cowrie.json.* siblings (historical rotated logs).
func BackfillRotatedLogs(st *store.Store, currentPath string, adminIPs []string) {
	backfillRotatedLogs(st, currentPath, adminIPs)
}

// backfillRotatedLogs ingests cowrie.json.YYYY-MM-DD siblings when the active log rotates.
func backfillRotatedLogs(st *store.Store, currentPath string, adminIPs []string) {
	if err := BackfillRotatedLogsContext(context.Background(), st, currentPath, adminIPs); err != nil {
		log.Print("cowrie rotated backfill failed")
	}
}

func BackfillRotatedLogsContext(ctx context.Context, st *store.Store, currentPath string, adminIPs []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := filepath.Dir(currentPath)
	base := filepath.Base(currentPath)
	matches, err := filepath.Glob(filepath.Join(dir, base+".*"))
	if err != nil {
		return err
	}
	var firstErr error
	for _, p := range matches {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == currentPath {
			continue
		}
		// Best-effort, but surface failures: a corrupt or unreadable rotated
		// log was previously swallowed silently, hiding lost telemetry.
		if _, err := IngestFileAppendContext(ctx, st, p, adminIPs); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.reader.Read(p)
	if r.ctx.Err() != nil {
		return n, r.ctx.Err()
	}
	return n, err
}

// syncCowrieActorsContext folds new evidence into the persisted roll-ups for
// only the actors touched by this page.
func syncCowrieActorsContext(ctx context.Context, st *store.Store, fresh []*models.Event, adminIPs []string, previous *store.IngestState, next store.IngestState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	admin := actor.AdminSet(adminIPs)
	actor.AssignCowrieActorIDs(fresh, admin)
	touched := touchedActorIDs(fresh)
	if len(touched) == 0 {
		// A metadata-only, skipped or admin page still has a position.
		return st.AppendCowriePage(ctx, fresh, nil, previous, next)
	}
	actors, err := buildCowrieActorsForIDs(st, fresh, touched, admin)
	if err != nil {
		return err
	}
	return st.AppendCowriePage(ctx, fresh, actors, previous, next)
}

// touchedActorIDs returns the distinct non-empty actor IDs stamped on the
// fresh events (admin events have a blank ID and are skipped).
func touchedActorIDs(fresh []*models.Event) []string {
	seen := map[string]struct{}{}
	var ids []string
	for _, e := range fresh {
		if e == nil || e.ActorID == "" {
			continue
		}
		if _, ok := seen[e.ActorID]; ok {
			continue
		}
		seen[e.ActorID] = struct{}{}
		ids = append(ids, e.ActorID)
	}
	return ids
}

// buildCowrieActorsForIDs aggregates the touched actor IDs by FOLDING the
// fresh batch into each actor's persisted aggregate (actors + actor_users +
// actor_ips), not by re-scanning the actor's event history. The re-scan it
// replaces read every event a touched actor had ever produced on every tick —
// for the reference deployment's 300k-event HASSH actor that was ~98.5% of
// the daemon's lifetime allocations (13.8 TB, ~1.4 GC/sec). Folding reads
// O(usernames + IPs) per actor instead.
//
// Legacy fallback: rows written before schema v18 have flags=0, which is
// indistinguishable from a genuinely signal-less aggregate. Recover only the
// missing signal bits from retained events, never replace lifetime counters,
// usernames or IP totals with a retention-limited re-aggregation.
func buildCowrieActorsForIDs(st *store.Store, fresh []*models.Event, ids []string, admin *netmatch.Set) ([]*models.AggregatedActor, error) {
	states, err := st.ActorStatesForIDs(ids)
	if err != nil {
		return nil, err
	}
	cc := actor.NewCowrieCollector(admin)
	var legacy []string
	for _, id := range ids {
		stt := states[id]
		if stt == nil || stt.Actor == nil {
			continue // brand-new actor: fresh events alone define it
		}
		if stt.Actor.Flags == 0 && stt.Actor.EventCount > 0 {
			legacy = append(legacy, id)
		}
	}
	if len(legacy) > 0 {
		if err := st.IterateEventsByActorIDs(legacy, func(e *models.Event) error {
			states[e.ActorID].Actor.Flags |= actor.CowrieEventFlags(e)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	for _, stt := range states {
		cc.SeedActorState(stt.Actor, stt.Users, stt.IPs)
	}
	for _, e := range fresh {
		cc.Add(e)
	}
	return cc.Finalize(), nil
}

// persistEvents handles the full-replace ingest (IngestFile, replace=true):
// the events slice IS the entire cowrie universe, so we rebuild every actor
// from it and atomically replace the source's events + actors. There is no
// append branch here on purpose — the append/dedup path is IngestFileAppend,
// which dedups via batchDedupCowrie before writing. A non-replace branch here
// would insert without dedup and double-count on re-ingest, so it is omitted.
func persistEvents(st *store.Store, events []*models.Event, adminIPs []string) (*Result, error) {
	admin := actor.AdminSet(adminIPs)
	actor.AssignCowrieActorIDs(events, admin)
	actors := actor.BuildFromCowrieAggregated(events, admin)
	if err := st.ReplaceSourceEventsAndActorsAgg(models.SourceCowrie, events, actors); err != nil {
		return nil, fmt.Errorf("persist cowrie events and actors: %w", err)
	}
	return &Result{Events: len(events), Actors: len(actors)}, nil
}

// ttyBinding pairs a closed cowrie ttylog (named by its sha256) with the
// session that produced it. Cowrie emits this mapping in
// `cowrie.log.closed` events, which we DON'T persist as regular events
// (no useful kind), so we surface them as a side output of parsing.
type ttyBinding struct {
	SHA       string
	SessionID string
	TS        time.Time
}

// sideBindings are the non-event facts a parse pass extracts from cowrie
// lines that we don't store as events: the ttylog sha->session map, and the
// session->HASSH map (cowrie emits hassh only on cowrie.client.kex, which
// carries no useful event kind, but the fingerprint must reach the session's
// login/command events for actor clustering).
type sideBindings struct {
	tty      []ttyBinding
	hassh    map[string]string // session id -> hassh
	duration map[string]int64  // session id -> duration_ms (cowrie.session.closed)
	arch     map[string]string // session id -> client arch (cowrie.session.params)
	// Research observations never become events or actor signals.
	decoys []store.DecoyObservation
	sensor []store.ResearchSensorObservation
}

func (b *sideBindings) addHASSH(sessionID, hassh string) {
	if sessionID == "" || hassh == "" {
		return
	}
	if b.hassh == nil {
		b.hassh = map[string]string{}
	}
	if _, ok := b.hassh[sessionID]; !ok {
		b.hassh[sessionID] = hassh
	}
}

func (b *sideBindings) addDuration(sessionID string, durationMs int64) {
	if sessionID == "" || durationMs <= 0 {
		return
	}
	if b.duration == nil {
		b.duration = map[string]int64{}
	}
	// A session closes once; keep the first non-zero duration seen.
	if _, ok := b.duration[sessionID]; !ok {
		b.duration[sessionID] = durationMs
	}
}

func (b *sideBindings) addArch(sessionID, arch string) {
	if sessionID == "" || arch == "" {
		return
	}
	if b.arch == nil {
		b.arch = map[string]string{}
	}
	if _, ok := b.arch[sessionID]; !ok {
		b.arch[sessionID] = arch
	}
}

const signatureBytes = 512

// Keep the legacy digest format for a full prefix. A shorter fingerprint
// carries its byte count so it stays comparable when the file grows. Only
// include committed bytes: an unterminated record is not part of the cursor.
func checkpointHead(head []byte, offset int64) string {
	n := int(min(int64(len(head)), offset))
	if n <= 0 {
		return ""
	}
	sum := sha256.Sum256(head[:n])
	digest := hex.EncodeToString(sum[:8])
	if n == signatureBytes {
		return digest
	}
	return strconv.Itoa(n) + ":" + digest
}

func matchesCheckpointHead(head []byte, prev store.IngestState) bool {
	if prev.HeadSig == "" {
		// Older versions didn't fingerprint short files. Re-read once
		// rather than silently skipping a replacement at the same size.
		return prev.Offset == 0
	}
	n := signatureBytes
	if length, _, ok := strings.Cut(prev.HeadSig, ":"); ok {
		var err error
		n, err = strconv.Atoi(length)
		if err != nil || n <= 0 || n >= signatureBytes {
			return false
		}
	}
	return len(head) >= n && checkpointHead(head, int64(n)) == prev.HeadSig
}

// maxLineBytes caps a single cowrie JSON line. Cowrie logs attacker-controlled
// fields (command input, username, password) verbatim, so a line can be made
// arbitrarily large; we discard anything past this bound rather than buffer it.
const maxLineBytes = 2 * 1024 * 1024

// lineChunk is one logical line read from the cowrie log.
type lineChunk struct {
	data       []byte // line body (without the trailing newline); empty if oversized
	length     int64  // bytes of the body actually on disk (excluding the newline)
	terminated bool   // true if a trailing '\n' was present
	oversized  bool   // true if the line exceeded maxLineBytes and was discarded
}

// readLineBounded reads up to and including the next '\n'. If the line exceeds
// `max`, it keeps draining bytes to the newline (so the caller learns the true
// on-disk length and terminator state, and can advance the offset past the
// poison line) but discards the body to bound memory. The returned error is
// io.EOF when the stream ended; chunk.terminated distinguishes a complete line
// from a partial tail.
func readLineBounded(br *bufio.Reader, max int) (lineChunk, error) {
	var c lineChunk
	for {
		part, err := br.ReadSlice('\n')
		c.terminated = err == nil
		if c.terminated {
			part = part[:len(part)-1]
		}
		c.length += int64(len(part))
		switch {
		case c.length > int64(max):
			c.data, c.oversized = nil, true
		case c.data == nil && err != bufio.ErrBufferFull:
			// Borrow the buffer on the common path. Callers consume the
			// result before the next read; fragments that must survive a
			// refill are copied below.
			c.data = part
		default:
			c.data = append(c.data, part...)
		}
		if err != bufio.ErrBufferFull {
			return c, err
		}
	}
}

// parseReader returns parsed events, the count of skipped/malformed lines,
// and the exact number of bytes consumed (newline-terminated). The byte count
// lets IngestFileAppend advance the persisted offset accurately.
//
// processFinalPartial controls the unterminated trailing line:
//   - false (incremental append): a final line without '\n' is treated as a
//     partial mid-write — NOT parsed and NOT counted in `consumed`, so the
//     offset stays before it and it is re-read once cowrie finishes the line.
//   - true (full-replace of a complete static file): the trailing line is a
//     legitimate final record and is parsed.
const appendPageRecords = 1024
const appendPageBytes = 8 << 20

func parseReader(r io.Reader, processFinalPartial bool) ([]*models.Event, int, int64, sideBindings, error) {
	return parseReaderPage(bufio.NewReaderSize(r, 256*1024), processFinalPartial, 0, 0)
}

// A nil limit (zero) keeps full-replace semantics. Live append uses a
// persistent reader so buffered bytes are not lost across page commits.
func parseReaderPage(br *bufio.Reader, processFinalPartial bool, recordLimit int, byteLimit int64) ([]*models.Event, int, int64, sideBindings, error) {
	var out []*models.Event
	var bindings sideBindings
	var skipped int
	var consumed int64

	// Unlike Scanner, the bounded reader drains an oversized line through
	// its newline. Incomplete lines are left at the persisted logical offset.
	for records := 0; (recordLimit == 0 || records < recordLimit) && (byteLimit == 0 || consumed < byteLimit); records++ {
		chunk, err := readLineBounded(br, maxLineBytes)
		if chunk.length == 0 && chunk.terminated && err == nil {
			consumed++
			continue
		}
		if !chunk.terminated {
			// A genuine read error (not a clean EOF) means the underlying file
			// read failed — surface it rather than silently treating the
			// truncated stream as a complete parse. Bytes already counted in
			// `consumed` stay valid (they were fully-terminated lines).
			if err != nil && !errors.Is(err, io.EOF) {
				return out, skipped, consumed, bindings, err
			}
			// No trailing newline: an incomplete final line. For incremental
			// ingest, leave the offset before it so it's re-read once complete.
			// For a full replace of a complete file, process it as the last
			// record. Oversized unterminated tails are always discarded.
			if processFinalPartial && !chunk.oversized && len(chunk.data) > 0 {
				if line := strings.TrimSpace(string(chunk.data)); line != "" {
					if rec, ok := decodeCowrieLine(line, &bindings); ok {
						if e, ok := toEvent(rec, line); ok {
							out = append(out, e)
						} else if rec.EventID != decoyFileEventID && !isResearchSensorEvent(rec.EventID) {
							skipped++
						}
					} else {
						skipped++
					}
				}
			}
			break
		}

		// A complete line: its bytes plus the newline are durably consumed,
		// whether or not it parses.
		consumed += chunk.length + 1

		if chunk.oversized {
			// Line exceeded the cap; we discarded its body but consumed its
			// bytes so ingest advances instead of wedging. Count as skipped.
			skipped++
			if err != nil {
				break
			}
			continue
		}

		if line := strings.TrimSpace(string(chunk.data)); line != "" {
			if rec, ok := decodeCowrieLine(line, &bindings); ok {
				if e, ok := toEvent(rec, line); ok {
					out = append(out, e)
				} else if rec.EventID != decoyFileEventID && !isResearchSensorEvent(rec.EventID) {
					skipped++
				}
			} else {
				skipped++
			}
		}

		if err != nil {
			break // io.EOF after a fully-terminated line
		}
	}
	return out, skipped, consumed, bindings, nil
}

// decodeCowrieLine unmarshals one JSON line into a cowrieLine. It also captures
// side-channel bindings that are NOT surfaced as events (keeping MITRE/
// IOC/UI free of cowrie's log-rotation and key-exchange noise):
//   - cowrie.log.closed:  ttylog sha -> session
//   - cowrie.client.kex:  session -> HASSH (the ONLY event carrying hassh;
//     the fingerprint is stamped onto the session's real events downstream)
//   - cowrie.shardlure.decoy_file: exact typed decoy-file evidence, stored in
//     its own table and never mapped to an EventKind
//   - ShardLure SSH requests and transfer outcomes, and exact session close
//     times for bounding research observations
//
// Returns ok=false on malformed JSON or invalid typed sensor evidence.
func decodeCowrieLine(line string, bindings *sideBindings) (cowrieLine, bool) {
	var rec cowrieLine
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return cowrieLine{}, false
	}
	if rec.EventID == "cowrie.log.closed" && rec.SHA256 != "" && rec.Session != "" {
		if ts, ok := parseTS(rec.Timestamp); ok {
			bindings.tty = append(bindings.tty, ttyBinding{
				SHA:       strings.ToLower(strings.TrimSpace(rec.SHA256)),
				SessionID: rec.Session,
				TS:        ts,
			})
		}
	}
	if rec.EventID == "cowrie.client.kex" && rec.HASSH != "" && rec.Session != "" {
		bindings.addHASSH(rec.Session, strings.TrimSpace(rec.HASSH))
	}
	if rec.EventID == "cowrie.session.closed" && rec.Session != "" {
		if ms := int64(toInt(rec.DurationMs)); ms > 0 {
			bindings.addDuration(rec.Session, ms)
		}
	}
	if rec.EventID == "cowrie.session.params" && rec.Session != "" {
		bindings.addArch(rec.Session, strings.TrimSpace(rec.Arch))
	}
	if rec.EventID == decoyFileEventID {
		if obs, ok := decoyObservationFromLine(rec); ok {
			bindings.decoys = append(bindings.decoys, obs)
		}
	}
	if isResearchSensorEvent(rec.EventID) || rec.EventID == "cowrie.session.closed" {
		if obs, ok := researchSensorObservationFromLine(rec); ok {
			bindings.sensor = append(bindings.sensor, obs)
		} else if isResearchSensorEvent(rec.EventID) {
			return cowrieLine{}, false
		}
	}
	return rec, true
}

func toEvent(r cowrieLine, raw string) (*models.Event, bool) {
	if r.SrcIP == "" {
		return nil, false
	}
	kind, ok := mapKind(r.EventID)
	if !ok {
		return nil, false
	}
	ts, ok := parseTS(r.Timestamp)
	if !ok {
		return nil, false
	}
	srcPort := toInt(r.SrcPort)
	// Command captures the actual shell input from `cowrie.command.input`
	// events, or the fetched URL on `file_download`. We must NOT fall
	// back to r.Message: that field carries human-readable banners like
	// "Remote SSH version: ..." and "login attempt [...] failed" on
	// connect / failed-password events, which would pollute Top
	// Commands and any IOC extraction that walks the command column.
	command := strings.TrimSpace(r.Input)
	if command == "" && (kind == models.KindFileUp || kind == models.KindFileDown) && r.URL != "" {
		command = strings.TrimSpace(r.URL)
	}
	filename := r.Filename
	if filename == "" {
		filename = r.Outfile
	}
	if filename == "" {
		filename = r.DstPath
	}
	// The pinned Cowrie public-key checker logs the authentication key, not
	// a client banner. Only a version announcement supplies the latter.
	if kind == models.KindFailedPass && r.Fingerprint != "" && r.KeyType != "" {
		kind = models.KindFailedKey
	}
	// dst_ip/dst_port only carry meaning on direct-tcpip (proxy/pivot) events;
	// gate on the tunnel kind so a stray dst_* on some other cowrie eventid
	// can't leak into the proxy-targets aggregate.
	var dstIP string
	var dstPort int
	if kind == models.KindTunnel {
		dstIP = clip(strings.TrimSpace(r.DstIP), maxFieldBytes)
		dstPort = toInt(r.DstPort)
	}
	return &models.Event{
		TS:        ts,
		Source:    models.SourceCowrie,
		Kind:      kind,
		SrcIP:     r.SrcIP,
		SrcPort:   srcPort,
		Username:  clip(r.Username, maxFieldBytes),
		Password:  clip(r.Password, maxFieldBytes),
		SessionID: r.Session,
		HASSH:     r.HASSH,
		SSHClient: clip(r.SSHVersion, maxFieldBytes),
		Command:   clip(command, maxFieldBytes),
		SHA256:    strings.TrimSpace(r.SHA256),
		Filename:  clip(filename, maxFieldBytes),
		DstIP:     dstIP,
		DstPort:   dstPort,
		Raw:       clip(raw, maxRawBytes),
	}, true
}

// Field caps bound how much attacker-controlled text we persist per event.
// Real cowrie commands/usernames are far smaller; these only fence off abuse
// (a multi-hundred-KB "command") so the DB, in-memory event batches, and the
// dashboard can't be bloated by a single crafted line. Truncation is a pure
// byte-prefix so it stays deterministic — the dedup identity tuple includes
// username+command, and a stable prefix keeps re-ingest dedup correct.
const (
	maxFieldBytes = 64 * 1024
	maxRawBytes   = 256 * 1024
)

// clip truncates s to at most max bytes, on a UTF-8 rune boundary so we never
// emit an invalid trailing rune.
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func mapKind(eventID string) (models.EventKind, bool) {
	switch eventID {
	case "cowrie.login.failed":
		return models.KindFailedPass, true
	case "cowrie.login.success":
		return models.KindAccepted, true
	case "cowrie.session.connect":
		return models.KindConnect, true
	case "cowrie.client.version":
		// Distinct from the connection itself: this is the client's identity
		// banner (hassh/ssh_client). Kept as its own kind so it is not counted
		// as a second connect for the same session. See KindClientVersion.
		return models.KindClientVersion, true
	case "cowrie.command.input", "cowrie.command.failed":
		// command.failed is a command cowrie doesn't emulate — often the most
		// interesting attacker input; it carries the same `input` field.
		return models.KindCommand, true
	case "cowrie.session.file_upload":
		return models.KindFileUp, true
	case "cowrie.session.file_download", "cowrie.session.file_download.failed":
		// The .failed variant still names the attacker's malware URL, a
		// valuable IOC even when the fetch didn't complete.
		return models.KindFileDown, true
	case "cowrie.direct-tcpip.request", "cowrie.direct-tcpip.redirect", "cowrie.direct-tcpip.tunnel":
		// Real cowrie forwarding eventids. (The former "cowrie.tunnel.local/
		// remote" cases matched nothing — those eventids don't exist in cowrie.)
		return models.KindTunnel, true
	default:
		return "", false
	}
}

func parseTS(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	// RFC3339Nano covers cowrie's default UTC output (it sets timezone=UTC,
	// emitting a trailing "Z"). But when an operator sets timezone=system,
	// cowrie formats with strftime %z, producing a numeric offset WITHOUT a
	// colon ("2026-07-03T14:05:06.123456+0200") that RFC3339Nano rejects —
	// which would silently drop EVERY event. Fall back to the no-colon layout
	// so a misconfigured timezone degrades to nothing worse than local-offset
	// timestamps (normalized to UTC on return).
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	default:
		return 0
	}
}
