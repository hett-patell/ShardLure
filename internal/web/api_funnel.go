package web

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/networkshard/shardlure/internal/observability"
)

type funnelStageJSON struct {
	Stage string `json:"stage"`
	Day   int64  `json:"day"`
	Week  int64  `json:"week"`
}

// funnelDirectionJSON is one direction's transfer telemetry. Pending includes
// events with no capture job (untracked) plus pending/retry/leased jobs;
// ArchivedHashes counts distinct actual result hashes among archived jobs
// only, never attacker-declared expected hashes.
type funnelDirectionJSON struct {
	Events         int64 `json:"events"`
	Archived       int64 `json:"archived"`
	Pending        int64 `json:"pending"`
	Rejected       int64 `json:"rejected"`
	ArchivedHashes int64 `json:"archivedHashes"`
}

type funnelTransferJSON struct {
	Uploads         funnelDirectionJSON `json:"uploads"`
	Downloads       funnelDirectionJSON `json:"downloads"`
	FailedDownloads int64               `json:"failedDownloads"` // subset of downloads.events, not archive failures
}

type funnelFileJSON struct {
	Redirects     int64 `json:"redirects"`
	Stdin         int64 `json:"stdin"`
	Unknown       int64 `json:"unknown"`
	TTYRecordings int64 `json:"ttyRecordings"`
}

// funnelActivityJSON counts session activity separately from the funnel
// stages: authFailed is sessions with a failed login attempt, accepted is
// sessions that logged in, commands is sessions that ran a command, and
// tunnels is sessions with Cowrie direct-tcpip events. These are independent
// observations, so the client must not read them as a sequential funnel.
type funnelActivityJSON struct {
	Connected  int64 `json:"connected"`
	AuthFailed int64 `json:"authFailed"`
	Accepted   int64 `json:"accepted"`
	Commands   int64 `json:"commands"`
	Tunnels    int64 `json:"tunnels"`
}

type funnelTelemetryJSON struct {
	Activity  funnelActivityJSON `json:"activity"`
	Transfers funnelTransferJSON `json:"transfers"`
	Files     funnelFileJSON     `json:"files"`
}

type funnelJSON struct {
	Available      bool                `json:"available"`
	At             string              `json:"at,omitempty"`
	Stages         []funnelStageJSON   `json:"stages"`
	TransferSignal *funnelStageJSON    `json:"transferSignal,omitempty"`
	Day            funnelTelemetryJSON `json:"day"`
	Week           funnelTelemetryJSON `json:"week"`
}

func funnelTelemetry(w observability.FunnelWindow) funnelTelemetryJSON {
	return funnelTelemetryJSON{
		Activity: funnelActivityJSON{
			Connected:  w.Connected,
			AuthFailed: w.AuthFailed,
			Accepted:   w.LoggedIn,
			Commands:   w.RanCommands,
			Tunnels:    w.Tunnel,
		},
		Transfers: funnelTransferJSON{
			Uploads: funnelDirectionJSON{
				Events:         w.UploadEvents,
				Archived:       w.UploadArchived,
				Pending:        w.UploadPending,
				Rejected:       w.UploadRejected,
				ArchivedHashes: w.UploadHashes,
			},
			Downloads: funnelDirectionJSON{
				Events:         w.DownloadEvents,
				Archived:       w.DownloadArchived,
				Pending:        w.DownloadPending,
				Rejected:       w.DownloadRejected,
				ArchivedHashes: w.DownloadHashes,
			},
			FailedDownloads: w.FailedDownloads,
		},
		Files: funnelFileJSON{
			Redirects:     w.RedirectEvents,
			Stdin:         w.StdinEvents,
			Unknown:       w.UnknownFileEvents,
			TTYRecordings: w.TTYRecordings,
		},
	}
}

// handleIntelFunnel serves the payload funnel the live sampler last pushed
// into the monitor. It never queries the store: the 7-day funnel costs
// seconds on the ARM sensor, and /metrics already pays for it once every
// five minutes, so a dashboard poll reads that snapshot instead.
func (s *Server) handleIntelFunnel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	out := funnelJSON{Stages: []funnelStageJSON{}}
	if s.monitor != nil {
		snap := s.monitor.Snapshot()
		f := snap.Funnel
		if !f.At.IsZero() {
			// Same predicate as shardlure_payload_funnel_available, so a
			// stopped sampler shows "(stale)" here too.
			out.Available = f.Available(snap.At)
			out.At = f.At.UTC().Format(time.RFC3339)
			out.Day, out.Week = funnelTelemetry(f.Day), funnelTelemetry(f.Week)
			out.Stages, out.TransferSignal = splitFunnelStages(f.Day.Stages(), f.Week.Stages())
		}
	}
	_ = json.NewEncoder(w).Encode(out)
}

// Preserve the historical HTTP stages contract; this classifier is new
// telemetry rather than a replacement for download_attempt's old meaning.
func splitFunnelStages(day, week []observability.FunnelStage) ([]funnelStageJSON, *funnelStageJSON) {
	out := make([]funnelStageJSON, 0, len(day))
	var signal *funnelStageJSON
	for i := range day {
		stage := funnelStageJSON{Stage: day[i].Name, Day: day[i].N, Week: week[i].N}
		if stage.Stage == "transfer_signal" {
			signal = &stage
			continue
		}
		out = append(out, stage)
	}
	return out, signal
}
