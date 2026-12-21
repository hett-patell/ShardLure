package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// EventIdentity is the tuple the append-mode ingest dedups match on. It is
// the superset used by both sources: journal events carry no session, so
// SessionID is "" there and simply never mismatches.
type EventIdentity struct {
	TS        string // CanonicalEventTime, exactly as persisted
	Kind      models.EventKind
	SrcIP     string
	SrcPort   int
	Raw       string
	SessionID string
	Username  string
	Command   string
	// Cowrie-only discriminators. Keep the original kind of file events
	// separate from their normalized activity kind.
	SHA256, Filename, DstIP, FileEventID, SFTPCloseReason string
	AuthFingerprint                                       string
	DstPort                                               int
}

// CowrieEventIdentity compares meaningful event fields, not JSON whitespace
// or actor/HASSH enrichment. Only differentiate new fields for event kinds
// where the previous tuple discarded distinct observations.
func CowrieEventIdentity(e *models.Event) EventIdentity {
	id := EventIdentity{
		TS: CanonicalEventTime(e.TS), Kind: e.Kind, SrcIP: e.SrcIP,
		SessionID: e.SessionID, Username: e.Username, Command: e.Command,
	}
	switch e.Kind {
	case models.KindFailedPass, models.KindFailedKey:
		// Older Cowrie imports stored failed public-key auth as a failed
		// password. Keep a common identity namespace, then distinguish the
		// key by its original typed evidence (available to both versions).
		// If raw evidence was clipped, retain the old coarse identity: a
		// reimport of that same line must not create a duplicate.
		id.Kind = models.KindFailedPass
		if strings.Contains(e.Raw, `"fingerprint"`) || strings.Contains(e.Raw, `\u`) {
			var raw struct{ EventID, Fingerprint, Type string }
			if json.Unmarshal([]byte(e.Raw), &raw) == nil && raw.EventID == "cowrie.login.failed" && raw.Type != "" {
				id.AuthFingerprint = raw.Fingerprint
			}
		}
	case models.KindTunnel:
		id.DstIP, id.DstPort = e.DstIP, e.DstPort
	case models.KindFileUp, models.KindFileDown:
		id.SHA256 = strings.ToLower(strings.TrimSpace(e.SHA256))
		id.Filename = e.Filename
		var raw struct {
			EventID         string `json:"eventid"`
			SFTPCloseReason string `json:"sftp_close_reason"`
		}
		if json.Unmarshal([]byte(e.Raw), &raw) == nil {
			if raw.EventID == "cowrie.session.file_download.failed" {
				id.FileEventID = raw.EventID
			}
			switch raw.SFTPCloseReason {
			case "closed", "session_timeout", "idle_timeout", "hard_timeout", "connection_lost":
				id.SFTPCloseReason = raw.SFTPCloseReason
			}
		}
	case models.KindConnect:
		id.SrcPort = e.SrcPort
		var raw struct {
			DstPort json.RawMessage `json:"dst_port"`
		}
		if json.Unmarshal([]byte(e.Raw), &raw) == nil {
			port, err := strconv.ParseUint(strings.Trim(string(raw.DstPort), `"`), 10, 16)
			if err == nil {
				id.DstPort = int(port)
			}
		}
	}
	return id
}

// IterateEventIdentitiesByTS streams the identity tuple of every persisted
// event of the given source whose ts is in tsList, invoking fn per row.
// tsList is chunked to stay under SQLite's bound-parameter limit.
//
// The SQL deliberately filters on ts only, NOT source: any `source=...`
// constraint (parameter or literal) makes the planner pick a source-prefixed
// index and scan EVERY row of that source per chunk, while `ts IN (...)`
// alone is point lookups on idx_events_ts (both verified via EXPLAIN QUERY
// PLAN). The source filter is re-applied here in Go, so semantics are
// unchanged. This pathology bit the journal ingest once already after the
// cowrie side was fixed independently — which is why the workaround now
// lives in exactly one place.
func (s *Store) IterateEventIdentitiesByTS(ctx context.Context, source models.Source, tsList []string, fn func(EventIdentity)) error {
	// v20 writes fixed-width UTC; pre-v20 rows use RFC3339Nano with trailing
	// zeroes removed. Match both until backfill is finished, including during
	// the initial journal replay which precedes the background migration.
	keys := make([]string, 0, 2*len(tsList))
	seen := make(map[string]bool, 2*len(tsList))
	for _, raw := range tsList {
		ts, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return fmt.Errorf("event dedup: invalid timestamp")
		}
		canonical := CanonicalEventTime(ts)
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		// Keep pairs intact even if both strings are identical. An even-sized
		// chunk then probes both formats in one SQLite snapshot; backfill cannot
		// move a row from a later chunk into a previously examined one.
		keys = append(keys, canonical, ts.UTC().Format(time.RFC3339Nano))
	}
	tsList = keys
	const chunk = 400
	want := string(source)
	for i := 0; i < len(tsList); i += chunk {
		end := i + chunk
		if end > len(tsList) {
			end = len(tsList)
		}
		batch := tsList[i:end]
		placeholders := make([]string, len(batch))
		args := make([]any, 0, len(batch))
		for j, t := range batch {
			placeholders[j] = "?"
			args = append(args, t)
		}
		// COALESCE the nullable columns: rows predating the legacy-column
		// backfill hold NULL there (ADD COLUMN default), which would fail a
		// plain string scan — and a fresh parse of the same log line yields
		// "" for those fields, so NULL must compare as "".
		query := "SELECT source, ts, kind, COALESCE(src_ip,''), COALESCE(session_id,''), COALESCE(username,''), COALESCE(command,''), COALESCE(src_port,0), COALESCE(raw,''), COALESCE(sha256,''), COALESCE(filename,''), COALESCE(dst_ip,''), COALESCE(dst_port,0) FROM events WHERE ts IN (" +
			strings.Join(placeholders, ",") + ")"
		if err := s.QueryRowsContext(ctx, query, args, func(scan func(...any) error) error {
			var src string
			var id EventIdentity
			var event models.Event
			if err := scan(&src, &id.TS, &id.Kind, &id.SrcIP, &id.SessionID, &id.Username, &id.Command, &id.SrcPort, &id.Raw,
				&event.SHA256, &event.Filename, &event.DstIP, &event.DstPort); err != nil {
				return err
			}
			if src != want {
				return nil
			}
			ts, err := time.Parse(time.RFC3339Nano, id.TS)
			if err != nil {
				return fmt.Errorf("event dedup: invalid stored timestamp")
			}
			id.TS = CanonicalEventTime(ts)
			if source == models.SourceJournal {
				id.SessionID, id.Command = "", ""
			} else {
				event.TS, event.Kind, event.SrcIP, event.SrcPort = ts, id.Kind, id.SrcIP, id.SrcPort
				event.SessionID, event.Username, event.Command, event.Raw = id.SessionID, id.Username, id.Command, id.Raw
				id = CowrieEventIdentity(&event)
			}
			fn(id)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
