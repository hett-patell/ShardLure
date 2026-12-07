package cowrie

import (
	"encoding/json"
	"strconv"

	"github.com/networkshard/shardlure/internal/store"
)

const (
	sshRequestEventID      = "cowrie.shardlure.ssh_request"
	transferOutcomeEventID = "cowrie.shardlure.transfer_outcome"
)

func isResearchSensorEvent(eventID string) bool {
	return eventID == sshRequestEventID || eventID == transferOutcomeEventID
}

func researchSensorObservationFromLine(rec cowrieLine) (store.ResearchSensorObservation, bool) {
	ts, ok := parseTS(rec.Timestamp)
	if !ok {
		return store.ResearchSensorObservation{}, false
	}
	o := store.ResearchSensorObservation{TS: ts, SessionID: rec.Session, SrcIP: rec.SrcIP}
	switch rec.EventID {
	case "cowrie.session.closed":
		o.Closed = true
	case sshRequestEventID:
		if rec.RequestMode == "" || rec.TransferProtocol != "" || rec.TransferOutcome != "" || rec.DeclaredBytes != nil || rec.ReceivedBytes != nil {
			return store.ResearchSensorObservation{}, false
		}
		o.RequestMode = rec.RequestMode
	case transferOutcomeEventID:
		if rec.RequestMode != "" {
			return store.ResearchSensorObservation{}, false
		}
		declared, ok := researchByteCount(rec.DeclaredBytes)
		if !ok {
			return store.ResearchSensorObservation{}, false
		}
		received, ok := researchByteCount(rec.ReceivedBytes)
		if !ok {
			return store.ResearchSensorObservation{}, false
		}
		o.Transfer = store.ResearchTransferObservation{
			Protocol: rec.TransferProtocol, Outcome: rec.TransferOutcome, DeclaredBytes: declared, ReceivedBytes: received,
		}
	default:
		return store.ResearchSensorObservation{}, false
	}
	if err := store.ValidateResearchSensorObservation(o); err != nil {
		return store.ResearchSensorObservation{}, false
	}
	return o, true
}

// Absent is distinct from zero. Reject null, strings, fractions, and exponents
// rather than coercing a supplied value to an integer.
func researchByteCount(raw json.RawMessage) (*int64, bool) {
	if raw == nil {
		return nil, true
	}
	if len(raw) > 19 { // maximum digits in a nonnegative int64
		return nil, false
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return nil, false
	}
	return &n, true
}
