package web

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/networkshard/shardlure/internal/store"
)

// decoyResearchRowLimit bounds the newest observations in one response. The
// metadata table still carries exact per-asset counts for the whole window.
const decoyResearchRowLimit = 200

// handleResearchDecoys renders exact sensor-side decoy-file evidence. It never
// reads command text or file bodies: only the dedicated typed observation table
// feeds this response.
func (s *Server) handleResearchDecoys(w http.ResponseWriter, r *http.Request) {
	since, until := researchWindow(r)
	evidence, err := s.st.DecoyEvidenceBetween(r.Context(), since, until, decoyResearchRowLimit)
	if err != nil {
		httpError(w, "research_decoys", err, http.StatusInternalServerError)
		return
	}
	writeResearch(w, decoyResearchResponse(evidence))
}

func decoyResearchResponse(evidence store.DecoyEvidence) researchResponse {
	note := fmt.Sprintf(
		"Decoy file evidence comes only from exact cowrie.shardlure.decoy_file "+
			"sensor events for %d declared synthetic assets. A path named in a "+
			"command is a reference, not an access; command text is never counted "+
			"or returned. Window %s to %s (UTC): %d observations from %d sessions, "+
			"%d newest shown. A transfer observation means the SFTP read returned "+
			"bytes, not that the entire file was received or exfiltrated. Without "+
			"an event, transfer remains unknown. No events means coverage is "+
			"unknown (the optional instrumentation may be absent), not proof of no access.",
		len(store.DecoyAssets()),
		evidence.Since.Format("2006-01-02 15:04:05Z"),
		evidence.Until.Format("2006-01-02 15:04:05Z"),
		evidence.Total, evidence.Sessions, len(evidence.Observations))
	if evidence.Total == 0 {
		note = "No exact decoy-file sensor events were observed in this window. " +
			"This is unknown coverage: the optional Cowrie instrumentation may " +
			"not be installed, and file references in command text are never " +
			"treated as reads. Emulated reads and observed transfers are therefore " +
			"unknown, not zero. Window " +
			evidence.Since.Format("2006-01-02 15:04:05Z") + " to " +
			evidence.Until.Format("2006-01-02 15:04:05Z") + " (UTC)."
	}

	observations := make([]researchRow, 0, len(evidence.Observations))
	for _, obs := range evidence.Observations {
		observations = append(observations, researchRow{
			Cells: []string{
				obs.TS.UTC().Format("2006-01-02 15:04:05Z"),
				obs.AssetID,
				decoyOperation(obs.Evidence),
				decoyEvidenceLabel(obs.Evidence),
				obs.SrcIP,
			},
			Session: obs.SessionID,
		})
	}

	assets := make([]researchRow, 0, len(evidence.Assets))
	for _, asset := range evidence.Assets {
		last := "—"
		if !asset.LastSeen.IsZero() {
			last = asset.LastSeen.UTC().Format("2006-01-02 15:04:05Z")
		}
		assets = append(assets, researchRow{Cells: []string{
			asset.Asset.ID,
			asset.Asset.Path,
			strconv.Itoa(asset.Reads),
			strconv.Itoa(asset.Denied),
			strconv.Itoa(asset.Transfers),
			last,
		}})
	}

	return researchResponse{
		Note: note,
		Tables: []researchTable{
			{
				Title:   "Declared synthetic decoy assets",
				Columns: []string{"Asset ID", "Synthetic path", "Emulated reads", "Denied accesses", "Observed transfers", "Last sensor event"},
				Rows:    assets,
			},
			{
				Title:   "Decoy file sensor observations",
				Columns: []string{"Observed (UTC)", "Asset", "Operation", "Evidence class", "Source IP"},
				Rows:    observations,
			},
		},
	}
}

func decoyOperation(evidence string) string {
	switch evidence {
	case store.DecoyEvidenceEmulatedRead:
		return "read"
	case store.DecoyEvidenceDenied:
		return "denied"
	case store.DecoyEvidenceObservedTransfer:
		return "transfer"
	default:
		return "unknown"
	}
}

func decoyEvidenceLabel(evidence string) string {
	switch evidence {
	case store.DecoyEvidenceEmulatedRead:
		return "emulated read"
	case store.DecoyEvidenceDenied:
		return "declared-asset denial"
	case store.DecoyEvidenceObservedTransfer:
		return "observed transfer (first delivered bytes)"
	default:
		return "unknown"
	}
}
