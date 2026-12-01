package store

import (
	"context"
	"time"
)

const (
	researchKeyLimitDefault = 200
	researchKeyLimitMax     = 500
)

// ResearchKeyMention is an exact public-key fingerprint recorded by the
// campaign recorder from decoy command/file text. It is a mention, never an
// authentication.
type ResearchKeyMention struct {
	Fingerprint string
	Label       string
	Session     string
	Sessions    int
	IPs         int
	FirstSeen   time.Time
	LastSeen    time.Time
}

// ResearchAcceptedRecord is one retained journal accepted-publickey event.
// Raw is handed to the journal parser for an anchored, full-record check; it
// is never rendered by the research view.
type ResearchAcceptedRecord struct {
	TS       time.Time
	SrcIP    string
	Username string
	Raw      string
}

// ResearchKeyEvidence is the bounded passive input to the SSH key-role audit.
type ResearchKeyEvidence struct {
	Mentions          []ResearchKeyMention
	Accepted          []ResearchAcceptedRecord
	MentionsTruncated bool
	AcceptedTruncated bool
}

// ResearchKeysBetween reads exact decoy key mentions and retained host
// accepted-publickey journal records overlapping [since, until). Both reads
// are capped at limit+1 rows so truncation is observable without a full-table
// scan; callers must treat a truncated result as incomplete evidence.
func (s *Store) ResearchKeysBetween(ctx context.Context, since, until time.Time, limit int) (ResearchKeyEvidence, error) {
	if limit <= 0 {
		limit = researchKeyLimitDefault
	}
	if limit > researchKeyLimitMax {
		limit = researchKeyLimitMax
	}
	out := ResearchKeyEvidence{
		Mentions: make([]ResearchKeyMention, 0, limit),
		Accepted: make([]ResearchAcceptedRecord, 0, limit),
	}

	// campaign_evidence stores canonical fixed-width UTC text. Restrict the
	// candidate set to the exact on-disk SHA256 fingerprint shape; the web
	// layer validates the base64 digest before calling it a fingerprint.
	rows, err := s.db.QueryContext(ctx, `
SELECT value,
  COALESCE(MAX(NULLIF(label,'')),''),
  COALESCE(MAX(session_id),''),
  COUNT(DISTINCT session_id),
  COUNT(DISTINCT NULLIF(src_ip,'')),
  MIN(first_seen), MAX(last_seen)
FROM campaign_evidence
WHERE kind='ssh_key'
  AND first_seen<? AND last_seen>=?
  AND length(value)=50 AND substr(value,1,7)='SHA256:'
GROUP BY value
ORDER BY MAX(last_seen) DESC, value
LIMIT ?`, formatFixedUTC(until), formatFixedUTC(since), limit+1)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var m ResearchKeyMention
		var first, last string
		if err := rows.Scan(&m.Fingerprint, &m.Label, &m.Session, &m.Sessions, &m.IPs, &first, &last); err != nil {
			rows.Close()
			return out, err
		}
		if m.FirstSeen, err = parseTime(first); err != nil {
			rows.Close()
			return out, err
		}
		if m.LastSeen, err = parseTime(last); err != nil {
			rows.Close()
			return out, err
		}
		out.Mentions = append(out.Mentions, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if len(out.Mentions) > limit {
		out.Mentions = out.Mentions[:limit]
		out.MentionsTruncated = true
	}

	// Journal accepted events, both migrated and legacy timestamp rows, in
	// the same exact-time branches the dashboard uses. Raw is selected because
	// the fingerprint is only meaningful from the complete authenticated
	// record; kind alone overmatches older/partial journald lines.
	columns := `source, kind, COALESCE(src_ip,'') AS src_ip, COALESCE(username,'') AS username, COALESCE(raw,'') AS raw`
	window, args := globalEventTimeBranches(columns, &since, `source='journal' AND kind='accepted'`, nil)
	rows, err = s.db.QueryContext(ctx, `SELECT exact_ts, src_ip, username, raw FROM (`+window+`)
WHERE exact_ts<? ORDER BY exact_ts DESC, raw DESC LIMIT ?`, append(args, formatFixedUTC(until), limit+1)...)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var exact, srcIP, username, raw string
		if err := rows.Scan(&exact, &srcIP, &username, &raw); err != nil {
			rows.Close()
			return out, err
		}
		ts, err := parseTime(exact)
		if err != nil {
			rows.Close()
			return out, err
		}
		out.Accepted = append(out.Accepted, ResearchAcceptedRecord{TS: ts, SrcIP: srcIP, Username: username, Raw: raw})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if len(out.Accepted) > limit {
		out.Accepted = out.Accepted[:limit]
		out.AcceptedTruncated = true
	}
	return out, nil
}
