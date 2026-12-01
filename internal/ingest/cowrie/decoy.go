package cowrie

import (
	"strings"

	"github.com/networkshard/shardlure/internal/store"
)

// decoyFileEventID is the exact event emitted by the optional ShardLure
// Cowrie instrumentation. It is intentionally not mapped to a models.EventKind:
// decoy evidence stays out of the command, download, tunnel, and actor paths.
const decoyFileEventID = "cowrie.shardlure.decoy_file"

// decoyObservationFromLine converts one structurally-valid Cowrie line into a
// typed observation. Everything not explicitly declared here — commands, paths,
// file contents, bytes, credentials — is ignored.
//
// Provenance is the trusted local Cowrie JSON log. Validation here rejects
// malformed fields and undeclared IDs; it is not cryptographic authentication.
func decoyObservationFromLine(rec cowrieLine) (store.DecoyObservation, bool) {
	ts, ok := parseTS(rec.Timestamp)
	if !ok {
		return store.DecoyObservation{}, false
	}
	evidence, ok := decoyEvidenceForMode(rec.DecoyMode)
	if !ok {
		return store.DecoyObservation{}, false
	}
	obs := store.DecoyObservation{
		TS:        ts,
		SessionID: strings.TrimSpace(rec.Session),
		SrcIP:     strings.TrimSpace(rec.SrcIP),
		AssetID:   strings.TrimSpace(rec.DecoyAsset),
		Evidence:  evidence,
	}
	if err := store.ValidateDecoyObservation(obs); err != nil {
		return store.DecoyObservation{}, false
	}
	return obs, true
}

// decoyEvidenceForMode accepts only the bounded emitter vocabulary. "read" is
// an emulated filesystem read, "denied" is a failed access to a declared asset,
// and "transfer" is bytes actually delivered through the SFTP read path.
func decoyEvidenceForMode(mode string) (string, bool) {
	switch strings.TrimSpace(mode) {
	case "read":
		return store.DecoyEvidenceEmulatedRead, true
	case "denied":
		return store.DecoyEvidenceDenied, true
	case "transfer":
		return store.DecoyEvidenceObservedTransfer, true
	default:
		return "", false
	}
}
