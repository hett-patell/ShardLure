package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/safefile"
	"github.com/networkshard/shardlure/internal/store"
)

const activityPageSize = 60

type payloadActivityResponse struct {
	Summary   captureSummary    `json:"summary"`
	Rows      []payloadActivity `json:"rows"`
	HasMore   bool              `json:"hasMore"`
	SampledAt time.Time         `json:"sampledAt"`
}

type payloadActivity struct {
	TS              string `json:"ts"`
	Activity        string `json:"activity"`
	Session         string `json:"session,omitempty"`
	SrcIP           string `json:"srcIp,omitempty"`
	Status          string `json:"status"`
	Reason          string `json:"reason,omitempty"`
	Attempts        int    `json:"attempts,omitempty"`
	SFTPCloseReason string `json:"sftpCloseReason,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	SizeBytes       int64  `json:"sizeBytes,omitempty"`
	Duplicate       bool   `json:"duplicate,omitempty"`
	Integrity       string `json:"integrity,omitempty"`
	DeclaredBytes   *int64 `json:"declaredBytes,omitempty"`
	ReceivedBytes   *int64 `json:"receivedBytes,omitempty"`
}

// Called only after handleCapture's dashboard auth. Do not add paths, URLs or
// free-form errors to this projection. A file job and an independent quarantine
// attempt can have different outcomes, even within one session.
func (s *Server) servePayloadActivity(w http.ResponseWriter, r *http.Request, scope string) {
	w.Header().Set("Cache-Control", "no-store")
	hours, ok := activityWindowHours(r.URL.Query().Get("window"))
	if !ok {
		http.Error(w, "invalid window", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	rows, err := s.st.PayloadActivity(r.Context(), now.Add(-time.Duration(hours)*time.Hour), now, scope, activityPageSize+1)
	if errors.Is(err, store.ErrActivityScope) {
		http.Error(w, "invalid activity", http.StatusBadRequest)
		return
	}
	if err != nil {
		httpError(w, "payload activity", err, http.StatusInternalServerError)
		return
	}
	// PayloadActivity validates the scope before touching SQLite. Only spend
	// an all-history summary read on a valid request with a readable page.
	sum, err := s.activitySummary.get(r.Context(), &s.bg, s.st.CaptureSummaryContext)
	if err != nil {
		httpError(w, "capture", err, http.StatusInternalServerError)
		return
	}
	resp := payloadActivityResponse{Summary: sum, HasMore: len(rows) > activityPageSize, SampledAt: now}
	if resp.HasMore {
		rows = rows[:activityPageSize]
	}
	resp.Rows = make([]payloadActivity, 0, len(rows))
	// Only inspect actual result hashes, never an expected hash or a path
	// from an event. Pin both roots and reuse duplicate inspections per page.
	type fileKey struct {
		dir, sha string
		size     int64
	}
	checks := make(map[fileKey]string)
	roots := make(map[string]*safefile.Root, 2)
	for _, row := range rows {
		if r.Context().Err() != nil {
			return
		}
		entry := payloadActivity{TS: row.TS.UTC().Format(time.RFC3339Nano), Activity: row.Activity,
			Session: row.SessionID, SrcIP: row.SrcIP, Status: row.Status, Reason: row.Reason,
			Attempts: row.Attempts, SFTPCloseReason: row.SFTPCloseReason,
			SHA256: row.SHA256, SizeBytes: row.SizeBytes, Duplicate: row.Duplicate,
			DeclaredBytes: row.DeclaredBytes, ReceivedBytes: row.ReceivedBytes}
		if row.SHA256 != "" {
			dir := "cowrie"
			if row.Status == "fetched" {
				dir = "quarantine"
			}
			key := fileKey{dir, row.SHA256, row.SizeBytes}
			if _, ok := checks[key]; !ok {
				if _, opened := roots[dir]; !opened && s.evidenceDir != "" {
					root, err := safefile.OpenRoot(filepath.Join(s.evidenceDir, dir))
					roots[dir] = root
					if err == nil {
						defer root.Close()
					}
				}
				checks[key] = researchArchiveIntegrity(roots[dir], store.ArchiveSample{SHA256: row.SHA256, Size: row.SizeBytes})
			}
			entry.Integrity = checks[key]
		}
		resp.Rows = append(resp.Rows, entry)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// Reject unsupported units rather than silently showing a different interval.
// Check the bound before multiplying days: even a syntactically valid integer
// can overflow when converted to hours.
func activityWindowHours(raw string) (int, bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return 24, true
	}
	unit := 1
	if strings.HasSuffix(v, "d") {
		unit, v = 24, strings.TrimSuffix(v, "d")
	} else {
		v = strings.TrimSuffix(v, "h")
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 90*24/unit {
		return 0, false
	}
	return n * unit, true
}
