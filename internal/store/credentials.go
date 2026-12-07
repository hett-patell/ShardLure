package store

import (
	"strings"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

// Credential frequency counts, aggregated in SQL.
//
// # WHY THIS IS NOT DONE IN GO OVER A WINDOW OF EVENTS
//
// The wordlist panel used to fetch the window's events and count them in
// memory. That fetch is deliberately capped (defaultWindowEventCap, 200k) to
// keep a poll path from materialising hundreds of MB, so on any deployment with
// more events than the cap the wordlist silently described a SAMPLE while
// presenting itself as the window total. Measured on a 30-day window holding
// 533,647 events:
//
//	root      shown 20,623   actual 51,967   (60% low)
//	admin     shown  4,211   actual 10,311   (59% low)
//	distinct usernames shown 3,800, actual 7,203 - 47% of the vocabulary missing
//
// For a panel whose entire purpose is credential COVERAGE, missing half the
// distinct values is not a rounding error. Counting is exactly what a database
// is for: this is an indexed aggregate over the same window that returns exact
// totals, reads no event bodies, and allocates one row per distinct value
// instead of one struct per event.
//
// Kinds mirror wordlist.isCredentialEvent - the authentication events that
// actually carry a credential. Keep the two in step.
var credentialKinds = []any{
	string(models.KindFailedPass),
	string(models.KindFailedKey),
	string(models.KindInvalidUser),
	string(models.KindAccepted),
}

// CredentialCount is one ranked credential observation.
type CredentialCount struct {
	Username string
	Password string
	Count    int
}

func credentialKindPlaceholders() string {
	return strings.TrimSuffix(strings.Repeat("?,", len(credentialKinds)), ",")
}

// TopUsernamesSince ranks distinct usernames by attempts in the window.
// limit <= 0 returns every distinct value, which is what a wordlist download
// wants; the JSON preview passes a limit.
func (s *Store) TopUsernamesSince(since time.Time, limit int) ([]CredentialCount, error) {
	return s.credentialCounts(`
		SELECT username, '', COUNT(*) AS c
		FROM credential_events
		WHERE COALESCE(username,'') <> '' AND username <> '?'
		GROUP BY username
		ORDER BY c DESC, username ASC`, since, limit)
}

// TopPasswordsSince ranks distinct passwords by attempts in the window.
func (s *Store) TopPasswordsSince(since time.Time, limit int) ([]CredentialCount, error) {
	return s.credentialCounts(`
		SELECT '', password, COUNT(*) AS c
		FROM credential_events
		WHERE COALESCE(password,'') <> ''
		GROUP BY password
		ORDER BY c DESC, password ASC`, since, limit)
}

// TopCombosSince ranks distinct username:password pairs in the window.
func (s *Store) TopCombosSince(since time.Time, limit int) ([]CredentialCount, error) {
	return s.credentialCounts(`
		SELECT username, password, COUNT(*) AS c
		FROM credential_events
		WHERE COALESCE(username,'') <> '' AND username <> '?'
		  AND COALESCE(password,'') <> ''
		GROUP BY username, password
		ORDER BY c DESC, username ASC, password ASC`, since, limit)
}

// CredentialQuality describes coverage and TXT ambiguities without returning
// credential values. Blank passwords are distinguished using retained Cowrie
// JSON only; an absent, non-text or unreadable value is never counted as blank.
type CredentialQuality struct {
	CowrieAuthEvents        int `json:"cowrieAuthEvents"`
	JournalAuthEvents       int `json:"journalAuthEvents"`
	ExplicitBlankPasswords  int `json:"explicitBlankPasswords"`
	BlankWithKnownUser      int `json:"blankWithKnownUser"`
	UnrecordedPasswords     int `json:"unrecordedPasswords"`
	UnreadablePasswordState int `json:"unreadablePasswordState"`
	UnknownUserEvents       int `json:"unknownUserEvents"`
	AmbiguousTXTPairs       int `json:"ambiguousTxtPairs"`
}

// CredentialQualitySince uses the same indexed authentication-event window
// as the wordlists. Only empty stored Cowrie fields require reading raw JSON.
func (s *Store) CredentialQualitySince(since time.Time) (CredentialQuality, error) {
	window, args := globalEventTimeBranches("source,username,password,CASE WHEN source='cowrie' AND COALESCE(password,'')='' THEN raw END AS raw", &since,
		"kind IN ("+credentialKindPlaceholders()+")", credentialKinds)
	var q CredentialQuality
	err := s.db.QueryRow("WITH auth AS ("+window+"), "+`
		observations AS MATERIALIZED (
			SELECT source,username,password,COALESCE(username,'') NOT IN ('','?') AS known_user,
				CASE
					WHEN source <> 'cowrie' OR COALESCE(password,'') <> '' THEN 'not_empty'
					WHEN NOT COALESCE(json_valid(raw),0) THEN 'unreadable'
					WHEN json_type(raw,'$.password') IS NULL OR json_type(raw,'$.password') <> 'text' THEN 'unrecorded'
					WHEN json_extract(raw,'$.password') = '' THEN 'blank'
					ELSE 'unreadable'
				END AS password_state
			FROM auth
		)
		SELECT COUNT(*) FILTER (WHERE source='cowrie'),
		       COUNT(*) FILTER (WHERE source='journal'),
		       COUNT(*) FILTER (WHERE password_state='blank'),
		       COUNT(*) FILTER (WHERE password_state='blank' AND known_user),
		       COUNT(*) FILTER (WHERE password_state='unrecorded'),
		       COUNT(*) FILTER (WHERE password_state='unreadable'),
		       COUNT(*) FILTER (WHERE NOT known_user),
		       (SELECT COUNT(*) FROM (
				SELECT 1 FROM observations
				WHERE known_user AND COALESCE(password,'') <> ''
				  AND (instr(username,':') > 0
				    OR instr(username,char(0)) > 0 OR instr(password,char(0)) > 0
				    OR instr(username,char(10)) > 0 OR instr(password,char(10)) > 0
				    OR instr(username,char(13)) > 0 OR instr(password,char(13)) > 0)
				GROUP BY username,password
		       ))
		FROM observations`, args...).Scan(&q.CowrieAuthEvents, &q.JournalAuthEvents,
		&q.ExplicitBlankPasswords, &q.BlankWithKnownUser, &q.UnrecordedPasswords,
		&q.UnreadablePasswordState, &q.UnknownUserEvents, &q.AmbiguousTXTPairs)
	return q, err
}

// DistinctCredentialCount is the true number of distinct values in the window,
// so the UI can report coverage without materialising the whole list.
func (s *Store) DistinctCredentialCount(column string, since time.Time) (int, error) {
	// Whitelisted, never interpolated from user input: the column name cannot be
	// parameterised and this is the only place it is chosen.
	switch column {
	case "username", "password":
	default:
		return 0, nil
	}
	window, args := credentialWindowQuery(since)
	filter := "COALESCE(" + column + ",'') <> ''"
	if column == "username" {
		// '?' represents an unknown username, but is a literal password in
		// TopPasswordsSince/TopCombosSince. The total must count that same pool.
		filter += " AND username <> '?'"
	}
	var n int
	err := s.db.QueryRow(window+`
		SELECT COUNT(DISTINCT `+column+`)
		FROM credential_events
		WHERE `+filter, args...).Scan(&n)
	return n, err
}

// Count in SQLite without materializing events. Both sides of the migration
// share an exact instant boundary, including a whole-second cutoff.
func credentialWindowQuery(since time.Time) (string, []any) {
	query, args := globalEventTimeBranches("username,password", &since,
		"kind IN ("+credentialKindPlaceholders()+")", credentialKinds)
	return "WITH credential_events AS (" + query + ") ", args
}

func (s *Store) credentialCounts(query string, since time.Time, limit int) ([]CredentialCount, error) {
	window, args := credentialWindowQuery(since)
	query = window + query
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialCount
	for rows.Next() {
		var c CredentialCount
		if err := rows.Scan(&c.Username, &c.Password, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
