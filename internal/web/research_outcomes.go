package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

const (
	researchOutcomeSessionPage      = 200
	researchOutcomeContributionPage = 100
	researchArchiveTransferPage     = 200
)

// handleResearchOutcomes serves the same-session outcome explorer. The cohort
// is selected by an explicit Cowrie connection start inside the common
// research window; a session settles on a recorded close or the stated grace,
// and anything newer is disclosed as incomplete rather than guessed.
func (s *Server) handleResearchOutcomes(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	since, until := researchWindow(r)
	out, err := s.st.ResearchSessionOutcomes(r.Context(), store.ResearchOutcomeOptions{
		Since:             since,
		Until:             until,
		Now:               time.Now().UTC(),
		Grace:             store.ResearchOutcomeGrace,
		SessionLimit:      researchOutcomeSessionPage,
		ContributionLimit: researchOutcomeContributionPage,
	})
	if err != nil {
		httpError(w, "research_outcomes", err, http.StatusInternalServerError)
		return
	}
	writeResearch(w, researchOutcomeResponse(out))
}

// handleResearchArchive drills one session's transfer events to their capture
// jobs and final archive result. The query parameter is the session id; no raw
// URL, command, filename or credential value is selected.
func (s *Server) handleResearchArchive(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardAuth(w, r) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	archive, err := s.st.ResearchSessionArchive(r.Context(), id, researchArchiveTransferPage)
	if err != nil {
		httpError(w, "research_archive", err, http.StatusInternalServerError)
		return
	}
	writeResearch(w, researchArchiveResponse(archive, researchArchiveTransferPage))
}

func researchOutcomeResponse(out store.ResearchOutcomes) researchResponse {
	counts := make(map[string]int, len(out.Counts))
	for _, c := range out.Counts {
		counts[c.Category] = c.Sessions
	}
	note := fmt.Sprintf(
		"Cowrie sessions whose first explicit connection started in %s to %s. A session is settled by a recorded Cowrie close or by no activity for %s; %s of %s cohort sessions are still incomplete and are not assigned a behaviour. Settled outcomes are disjoint. No authentication observed does not prove fingerprinting. SSH request counts can overlap and only use explicit requests after an accepted login. Older sensors may not record the request mode. Evidence lists are bounded.",
		out.Since.UTC().Format(time.RFC3339),
		out.Until.UTC().Format(time.RFC3339),
		out.Grace.String(),
		strconv.Itoa(out.IncompleteTotal),
		strconv.Itoa(out.TotalSessions),
	)

	summary := researchTable{
		Title:   "Settled outcome cohorts",
		Columns: []string{"Outcome", "Sessions", "Share of cohort"},
	}
	for _, category := range []string{
		store.ResearchOutcomeNoAuth,
		store.ResearchOutcomeAuthRejected,
		store.ResearchOutcomeAcceptedNoAct,
		store.ResearchOutcomeTunnel,
		store.ResearchOutcomeCommands,
		store.ResearchOutcomeTransfer,
		store.ResearchOutcomeMixed,
	} {
		summary.Rows = append(summary.Rows, researchRow{Cells: []string{
			researchOutcomeLabel(category),
			strconv.Itoa(counts[category]),
			researchShare(counts[category], out.TotalSessions),
		}})
	}

	modes := researchTable{Title: "SSH requests after login", Columns: []string{"Request", "Sessions"}}
	for _, item := range []struct {
		label string
		count int
	}{
		{"Non-interactive exec", out.RequestModes.Exec},
		{"Interactive shell", out.RequestModes.Shell},
		{"SFTP subsystem", out.RequestModes.SFTP},
		{"No request mode recorded", out.RequestModes.Unavailable},
	} {
		modes.Rows = append(modes.Rows, researchRow{Cells: []string{item.label, strconv.Itoa(item.count)}})
	}

	incomplete := researchTable{
		Title: fmt.Sprintf("Incomplete observations (%s total, newest %s)",
			strconv.Itoa(out.IncompleteTotal), strconv.Itoa(len(out.Incomplete))),
		Columns: []string{"Session", "Source IP", "Start", "Last seen", "Accepted", "Post commands", "Post tunnels", "Post file events"},
	}
	for _, sess := range out.Incomplete {
		incomplete.Rows = append(incomplete.Rows, researchRow{
			Cells: []string{
				sess.SessionID,
				sess.SrcIP,
				sess.Start.UTC().Format(time.RFC3339),
				sess.LastSeen.UTC().Format(time.RFC3339),
				researchBoolText(!sess.AcceptedAt.IsZero()),
				strconv.Itoa(sess.PostCommands),
				strconv.Itoa(sess.PostTunnels),
				strconv.Itoa(sess.PostTransfers),
			},
			Session: sess.SessionID,
		})
	}
	if len(incomplete.Rows) == 0 {
		incomplete.Rows = []researchRow{{Cells: []string{"none observed", "", "", "", "", "", "", ""}}}
	}

	sessions := researchTable{
		Title: fmt.Sprintf("Cohort sessions (showing %s of %s, newest first)",
			strconv.Itoa(len(out.Sessions)), strconv.Itoa(out.TotalSessions)),
		Columns: []string{"Session", "Source IP", "Start", "Last seen", "Complete", "Accepted", "Failed attempts", "Post commands", "Post tunnels", "Post file events", "Outcome"},
	}
	for _, sess := range out.Sessions {
		sessions.Rows = append(sessions.Rows, researchRow{
			Cells: []string{
				sess.SessionID,
				sess.SrcIP,
				sess.Start.UTC().Format(time.RFC3339),
				sess.LastSeen.UTC().Format(time.RFC3339),
				researchCompletenessLabel(sess.Completeness),
				researchBoolText(!sess.AcceptedAt.IsZero()),
				strconv.Itoa(sess.FailedAttempts),
				strconv.Itoa(sess.PostCommands),
				strconv.Itoa(sess.PostTunnels),
				strconv.Itoa(sess.PostTransfers),
				researchOutcomeLabel(sess.Outcome),
			},
			Session: sess.SessionID,
		})
	}
	if len(sessions.Rows) == 0 {
		sessions.Rows = []researchRow{{Cells: []string{"none observed", "", "", "", "", "", "", "", "", "", ""}}}
	}

	contributions := researchTable{
		Title:   "Recent post-login contributions (bounded)",
		Columns: []string{"Event", "Session", "Sensor kind", "Time", "Capture job", "State", "Reason", "Result hash"},
	}
	for _, c := range out.Contributions {
		job, state, reason := "none", "no job", ""
		if c.JobID > 0 {
			job = strconv.FormatInt(c.JobID, 10)
			state, reason = c.JobState, c.JobReason
		} else if c.DiscoveryReason != "" {
			state, reason = "discovery_error", c.DiscoveryReason
		}
		if c.Kind != string(models.KindFileDown) && c.Kind != string(models.KindFileUp) {
			state, reason = "n/a", ""
		}
		contributions.Rows = append(contributions.Rows, researchRow{
			Cells: []string{
				strconv.FormatInt(c.EventID, 10),
				c.SessionID,
				c.Kind,
				c.TS.UTC().Format(time.RFC3339),
				job,
				state,
				reason,
				c.ResultSHA256,
			},
			Session: c.SessionID,
		})
	}
	if len(contributions.Rows) == 0 {
		contributions.Rows = []researchRow{{Cells: []string{"none observed", "", "", "", "", "", "", ""}}}
	}

	return researchResponse{Note: note, Tables: []researchTable{summary, modes, incomplete, sessions, contributions}}
}

func researchArchiveResponse(archive store.ResearchArchive, limit int) researchResponse {
	shown := fmt.Sprintf("Showing up to %d of %d file event(s).", limit, archive.TotalTransfers)
	if archive.TotalTransfers == 0 {
		shown = "No Cowrie file events were recorded for this session."
	} else if archive.TotalTransfers <= limit {
		shown = fmt.Sprintf("Showing all %d file event(s).", archive.TotalTransfers)
	}
	note := fmt.Sprintf(
		"Transfer evidence for the selected session. %s archived capture job(s) produced %s distinct archived result hash(es). That count is not a disk-integrity check and does not prove execution. %d explicit upload outcome(s) were observed; the newest %d are shown separately. SFTP byte counts sum successful writes, which can overlap. Neither a close nor a missing outcome proves the whole file arrived. URLs, commands, filenames and credential values are omitted. %s",
		strconv.Itoa(archive.ArchivedJobs),
		strconv.Itoa(archive.ArchivedDistinctHashes),
		archive.TotalTransferObservations, len(archive.TransferObservations),
		shown,
	)
	result := researchTable{
		Title:   "Session archive result",
		Columns: []string{"File events", "Archived jobs", "Distinct archived hashes"},
		Rows: []researchRow{{
			Cells: []string{
				strconv.Itoa(archive.TotalTransfers),
				strconv.Itoa(archive.ArchivedJobs),
				strconv.Itoa(archive.ArchivedDistinctHashes),
			},
		}},
	}
	transfers := researchTable{
		Title:   "File events and capture outcomes",
		Columns: []string{"Event", "File activity", "Time", "Job", "State", "Job reason", "Result hash", "Bytes", "SFTP close reason"},
	}
	for _, t := range archive.Transfers {
		job, state, reason, size := "none", "no job", "", ""
		if t.JobID > 0 {
			job = strconv.FormatInt(t.JobID, 10)
			state, reason = t.State, t.Reason
			size = strconv.FormatInt(t.ResultSize, 10)
		} else if t.DiscoveryReason != "" {
			state, reason = "discovery_error", t.DiscoveryReason
		}
		transfers.Rows = append(transfers.Rows, researchRow{
			Cells: []string{
				strconv.FormatInt(t.EventID, 10),
				t.Activity,
				t.TS.UTC().Format(time.RFC3339),
				job,
				state,
				reason,
				t.ResultSHA256,
				size,
				t.SFTPCloseReason,
			},
		})
	}
	wireSummary, wireDetail := researchWireTransfers(archive)
	return researchResponse{Note: note, Tables: []researchTable{result, transfers, wireSummary, wireDetail}}
}

func researchOutcomeLabel(category string) string {
	switch category {
	case store.ResearchOutcomeNoAuth:
		return "connected, no authentication observed"
	case store.ResearchOutcomeAuthRejected:
		return "authentication attempted, no accepted login"
	case store.ResearchOutcomeAcceptedNoAct:
		return "accepted, no command, tunnel or file event recorded"
	case store.ResearchOutcomeTunnel:
		return "accepted, tunnel only"
	case store.ResearchOutcomeCommands:
		return "accepted, commands only"
	case store.ResearchOutcomeTransfer:
		return "accepted, file events only"
	case store.ResearchOutcomeMixed:
		return "accepted, mixed action"
	case store.ResearchOutcomeIncomplete:
		return "incomplete observation"
	default:
		return category
	}
}

func researchCompletenessLabel(completeness string) string {
	switch completeness {
	case "closed":
		return "closed (Cowrie)"
	case "grace":
		return "grace elapsed"
	case "incomplete":
		return "incomplete (within grace)"
	default:
		return completeness
	}
}

func researchShare(part, total int) string {
	if total <= 0 {
		return "0.0%"
	}
	return strconv.FormatFloat(float64(part)*100/float64(total), 'f', 1, 64) + "%"
}

func researchBoolText(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
