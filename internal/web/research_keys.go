package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/networkshard/shardlure/internal/ingest/journal"
)

const (
	// keyInventoryEnv points at an operator-supplied local JSON list of known
	// public-key fingerprints. It is read from the process environment, never
	// from a request; a request cannot choose a path to read.
	keyInventoryEnv = "SHARDLURE_KEY_INVENTORY"
	// Bounded so one misconfigured file cannot turn a dashboard read into an
	// unbounded local read or response.
	maxKeyInventoryBytes      = 256 << 10
	maxKeyInventoryEntries    = 1000
	maxKeyInventoryLabelRunes = 200
	maxResearchKeyRows        = 200
)

type keyInventoryEntry struct {
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label"`
}

// keyRole accumulates what each exact fingerprint was observed as. The role
// labels are deliberately about evidence, not about an operator or a verdict.
type keyRole struct {
	fingerprint string

	decoy      bool
	decoyFirst time.Time
	decoyLast  time.Time

	accepted       bool
	acceptedUsers  map[string]struct{}
	acceptedIPs    map[string]struct{}
	acceptedCount  int
	acceptedFirst  time.Time
	acceptedLast   time.Time
	inventory      bool
	inventoryLabel string
}

func (s *Server) handleResearchKeys(w http.ResponseWriter, r *http.Request) {
	if !s.researchRequireToken(w, r) {
		return
	}
	since, until := researchWindow(r)
	evidence, err := s.st.ResearchKeysBetween(r.Context(), since, until, maxResearchKeyRows)
	if err != nil {
		httpError(w, "research keys", err, http.StatusInternalServerError)
		return
	}
	inventory, inventoryNote := loadKeyInventory()

	roles := make(map[string]*keyRole)
	roleFor := func(fp string) *keyRole {
		role := roles[fp]
		if role == nil {
			role = &keyRole{fingerprint: fp}
			roles[fp] = role
		}
		return role
	}

	notes := []string{
		"Passive local evidence only. A decoy key mention is not a host login, an exact fingerprint match is not a compromise finding, and absence in this window is not proof a key was never used.",
	}
	if evidence.MentionsTruncated || evidence.AcceptedTruncated {
		notes = append(notes, fmt.Sprintf("Evidence tables were capped at %d rows; absence beyond the cap is unknown.", maxResearchKeyRows))
	}

	decoyRows := make([]researchRow, 0, len(evidence.Mentions))
	malformedDecoy := 0
	for _, m := range evidence.Mentions {
		if !journal.ValidSHA256Fingerprint(m.Fingerprint) {
			malformedDecoy++
			continue
		}
		role := roleFor(m.Fingerprint)
		role.decoy = true
		role.decoyFirst = m.FirstSeen
		role.decoyLast = m.LastSeen
		decoyRows = append(decoyRows, researchRow{
			Cells: []string{
				m.Fingerprint,
				researchKeyLabel(m.Label),
				strconv.Itoa(m.Sessions),
				strconv.Itoa(m.IPs),
				campaignJSONTime(m.FirstSeen),
				campaignJSONTime(m.LastSeen),
			},
			Session: m.Session,
		})
	}
	if malformedDecoy > 0 {
		notes = append(notes, fmt.Sprintf("%d malformed decoy fingerprint values were ignored.", malformedDecoy))
	}
	if len(decoyRows) == 0 {
		notes = append(notes, "No exact SHA256 SSH fingerprints appeared in decoy campaign evidence in the selected window.")
	}

	unknownAccepted := 0
	for _, record := range evidence.Accepted {
		parsed, ok := journal.ParseAcceptedPublicKey(record.Raw)
		if !ok {
			unknownAccepted++
			continue
		}
		role := roleFor(parsed.Fingerprint)
		role.accepted = true
		role.acceptedCount++
		if role.acceptedUsers == nil {
			role.acceptedUsers = make(map[string]struct{})
			role.acceptedIPs = make(map[string]struct{})
		}
		role.acceptedUsers[parsed.User] = struct{}{}
		role.acceptedIPs[parsed.IP] = struct{}{}
		role.acceptedFirst = minResearchTime(role.acceptedFirst, record.TS)
		role.acceptedLast = maxResearchTime(role.acceptedLast, record.TS)
	}
	if unknownAccepted > 0 {
		notes = append(notes, fmt.Sprintf("%d of %d retained host accepted-publickey records carried no complete SHA256 fingerprint and remain unknown.",
			unknownAccepted, len(evidence.Accepted)))
	}

	acceptedRoles := make([]*keyRole, 0, len(roles))
	for _, role := range roles {
		if role.accepted {
			acceptedRoles = append(acceptedRoles, role)
		}
	}
	sort.Slice(acceptedRoles, func(i, j int) bool {
		if !acceptedRoles[i].acceptedLast.Equal(acceptedRoles[j].acceptedLast) {
			return acceptedRoles[i].acceptedLast.After(acceptedRoles[j].acceptedLast)
		}
		return acceptedRoles[i].fingerprint < acceptedRoles[j].fingerprint
	})
	acceptedRows := make([]researchRow, 0, len(acceptedRoles))
	for _, role := range acceptedRoles {
		acceptedRows = append(acceptedRows, researchRow{Cells: []string{
			role.fingerprint,
			strconv.Itoa(len(role.acceptedUsers)),
			strconv.Itoa(len(role.acceptedIPs)),
			strconv.Itoa(role.acceptedCount),
			campaignJSONTime(role.acceptedFirst),
			campaignJSONTime(role.acceptedLast),
		}})
	}
	if len(acceptedRows) == 0 {
		if len(evidence.Accepted) == 0 {
			notes = append(notes, "No retained host accepted-publickey records were in the selected window; host acceptance state is unknown rather than negative.")
		} else {
			notes = append(notes, "Retained host accepted-publickey records had no parseable SHA256 fingerprint; host acceptance state is unknown.")
		}
	}

	inventoryRows := make([]researchRow, 0, len(inventory))
	for _, entry := range inventory {
		role := roleFor(entry.Fingerprint)
		role.inventory = true
		role.inventoryLabel = entry.Label
		inventoryRows = append(inventoryRows, researchRow{Cells: []string{entry.Fingerprint, entry.Label}})
	}
	if inventoryNote != "" {
		notes = append(notes, inventoryNote)
	} else if len(inventory) > 0 {
		notes = append(notes, "Operator key inventory reflects the current configured local list and has no historical observation time.")
	}

	overlap := make([]*keyRole, 0)
	for _, role := range roles {
		if keyRoleCount(role) >= 2 {
			overlap = append(overlap, role)
		}
	}
	sort.Slice(overlap, func(i, j int) bool {
		ri, rj := keyRoleCount(overlap[i]), keyRoleCount(overlap[j])
		if ri != rj {
			return ri > rj
		}
		li, lj := keyRoleLast(overlap[i]), keyRoleLast(overlap[j])
		if !li.Equal(lj) {
			return li.After(lj)
		}
		return overlap[i].fingerprint < overlap[j].fingerprint
	})
	overlapRows := make([]researchRow, 0, len(overlap))
	for _, role := range overlap {
		overlapRows = append(overlapRows, researchRow{Cells: []string{
			role.fingerprint,
			strings.Join(keyRoleNames(role), ", "),
			campaignJSONTime(keyRoleFirst(role)),
			campaignJSONTime(keyRoleLast(role)),
			role.inventoryLabel,
		}})
	}
	if len(overlapRows) == 0 {
		notes = append(notes, "No exact fingerprint matched more than one role in this window.")
	}

	writeResearch(w, researchResponse{
		Note: strings.Join(notes, " "),
		Tables: []researchTable{
			{
				Title:   "Decoy key mentions (campaign evidence)",
				Columns: []string{"Fingerprint", "Label", "Sessions", "Source IPs", "First seen", "Last seen"},
				Rows:    decoyRows,
			},
			{
				Title:   "Host accepted public keys (journal)",
				Columns: []string{"Fingerprint", "Users", "Source IPs", "Accepted records", "First accepted", "Last accepted"},
				Rows:    acceptedRows,
			},
			{
				Title:   "Operator key inventory",
				Columns: []string{"Fingerprint", "Label"},
				Rows:    inventoryRows,
			},
			{
				Title:   "Exact role overlap (review only)",
				Columns: []string{"Fingerprint", "Roles", "First observed", "Last observed", "Inventory label"},
				Rows:    overlapRows,
			},
		},
	})
}

func keyRoleCount(role *keyRole) int {
	n := 0
	for _, present := range []bool{role.decoy, role.accepted, role.inventory} {
		if present {
			n++
		}
	}
	return n
}

func keyRoleNames(role *keyRole) []string {
	names := make([]string, 0, 3)
	if role.decoy {
		names = append(names, "decoy mention")
	}
	if role.accepted {
		names = append(names, "host accepted")
	}
	if role.inventory {
		names = append(names, "operator inventory")
	}
	return names
}

func keyRoleFirst(role *keyRole) time.Time {
	first := role.decoyFirst
	if first.IsZero() {
		first = role.acceptedFirst
	} else {
		first = minResearchTime(first, role.acceptedFirst)
	}
	return first
}

func keyRoleLast(role *keyRole) time.Time {
	return maxResearchTime(role.decoyLast, role.acceptedLast)
}

func minResearchTime(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func maxResearchTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func researchKeyLabel(label string) string {
	label = strings.TrimSpace(label)
	runes := []rune(label)
	if len(runes) > maxKeyInventoryLabelRunes {
		runes = runes[:maxKeyInventoryLabelRunes]
	}
	return string(runes)
}

// loadKeyInventory reads the operator-configured local fingerprint list. It
// returns a bounded, sorted list and a human-readable state note. The note is
// emitted for unset, unreadable, invalid or empty inventories so a missing
// inventory is visibly unknown rather than silently empty.
func loadKeyInventory() ([]keyInventoryEntry, string) {
	path := strings.TrimSpace(os.Getenv(keyInventoryEnv))
	if path == "" {
		return []keyInventoryEntry{}, "Operator key inventory is not configured (" + keyInventoryEnv + " unset); inventory state is unknown."
	}
	// Fail before open on a configured FIFO; opening one could wait forever.
	before, err := os.Stat(path)
	if err != nil || !before.Mode().IsRegular() {
		logOperationError("research key inventory", errors.New("inventory is not an available regular file"))
		return nil, "Configured operator key inventory is unavailable; inventory state is unknown."
	}
	file, err := os.Open(path)
	if err != nil {
		logOperationError("research key inventory", err)
		return []keyInventoryEntry{}, "Configured operator key inventory is unavailable; inventory state is unknown."
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		logOperationError("research key inventory", errors.New("inventory is not a regular file"))
		return []keyInventoryEntry{}, "Configured operator key inventory is unavailable; inventory state is unknown."
	}
	if info.Size() > maxKeyInventoryBytes {
		logOperationError("research key inventory", errors.New("inventory exceeds size cap"))
		return []keyInventoryEntry{}, "Configured operator key inventory is invalid; inventory state is unknown."
	}
	data, err := io.ReadAll(io.LimitReader(file, maxKeyInventoryBytes+1))
	if err != nil || len(data) > maxKeyInventoryBytes {
		logOperationError("research key inventory", errors.New("inventory read failed or exceeded cap"))
		return []keyInventoryEntry{}, "Configured operator key inventory is invalid; inventory state is unknown."
	}
	entries, err := parseKeyInventory(data)
	if err != nil {
		logOperationError("research key inventory", err)
		return []keyInventoryEntry{}, "Configured operator key inventory is invalid; inventory state is unknown."
	}
	if len(entries) == 0 {
		return entries, "Operator key inventory is configured but contains no fingerprints."
	}
	return entries, ""
}

// parseKeyInventory accepts a JSON array of either string fingerprints or
// objects {"fingerprint":"SHA256:...","label":"..."}. Unknown object fields,
// non-SHA256 fingerprints, more than 1000 entries and trailing data are
// rejected: a partially understood inventory would be presented as complete
// and is worse than an explicit unknown.
func parseKeyInventory(data []byte) ([]keyInventoryEntry, error) {
	if data = bytes.TrimSpace(data); len(data) == 0 || data[0] != '[' {
		return nil, errors.New("inventory must be a JSON array")
	}
	var items []json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&items); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("inventory has trailing data")
	}
	if len(items) > maxKeyInventoryEntries {
		return nil, errors.New("inventory exceeds entry cap")
	}
	entries := make([]keyInventoryEntry, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		var entry keyInventoryEntry
		var fingerprint string
		if err := json.Unmarshal(item, &fingerprint); err == nil {
			entry.Fingerprint = fingerprint
		} else {
			strict := json.NewDecoder(bytes.NewReader(item))
			strict.DisallowUnknownFields()
			if err := strict.Decode(&entry); err != nil {
				return nil, err
			}
		}
		entry.Fingerprint = strings.TrimSpace(entry.Fingerprint)
		if !journal.ValidSHA256Fingerprint(entry.Fingerprint) {
			return nil, errors.New("inventory fingerprint is not a SHA256 fingerprint")
		}
		if _, ok := seen[entry.Fingerprint]; ok {
			continue
		}
		seen[entry.Fingerprint] = struct{}{}
		entry.Label = strings.TrimSpace(entry.Label)
		if utf8.RuneCountInString(entry.Label) > maxKeyInventoryLabelRunes {
			return nil, errors.New("inventory label exceeds rune cap")
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Label != entries[j].Label {
			return entries[i].Label < entries[j].Label
		}
		return entries[i].Fingerprint < entries[j].Fingerprint
	})
	return entries, nil
}
