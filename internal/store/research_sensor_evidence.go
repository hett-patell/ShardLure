package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// The exact UTC timestamp and typed fields identify a replay. Only absent
// byte counts use the internal -1 sentinel; rows returned to callers use nil.
const researchSensorEvidenceSchema = `
CREATE TABLE IF NOT EXISTS research_sensor_evidence (
  session_id     TEXT NOT NULL CHECK(length(CAST(session_id AS BLOB)) BETWEEN 1 AND 512),
  kind           TEXT NOT NULL,
  ts             TEXT NOT NULL CHECK(length(ts)=30),
  value          TEXT NOT NULL,
  outcome        TEXT NOT NULL,
  declared_bytes INTEGER NOT NULL CHECK(typeof(declared_bytes)='integer' AND declared_bytes>=-1),
  received_bytes INTEGER NOT NULL CHECK(typeof(received_bytes)='integer' AND received_bytes>=-1),
  src_ip         TEXT NOT NULL CHECK(length(src_ip) BETWEEN 1 AND 45),
  PRIMARY KEY (session_id, kind, ts, value, outcome, declared_bytes, received_bytes, src_ip),
  CHECK ((kind='request' AND value IN ('exec','shell','sftp') AND outcome=''
            AND declared_bytes=-1 AND received_bytes=-1)
      OR (kind='transfer' AND value IN ('scp','sftp')
            AND (value<>'sftp' OR declared_bytes=-1)
            AND (outcome='write_error'
              OR (value='sftp' AND outcome IN ('quota','closed_unknown'))
              OR (value='scp' AND received_bytes>=0 AND (
                (outcome='length_matched' AND declared_bytes=received_bytes)
                OR (outcome='partial' AND (declared_bytes=-1 OR received_bytes<declared_bytes))))))
      OR (kind='close' AND value='' AND outcome='' AND declared_bytes=-1 AND received_bytes=-1))
);
CREATE INDEX IF NOT EXISTS idx_research_sensor_evidence_session_ts ON research_sensor_evidence(session_id, ts);
CREATE INDEX IF NOT EXISTS idx_research_sensor_evidence_ts ON research_sensor_evidence(ts);
`

// ResearchSensorObservation contains only typed local Cowrie log evidence.
// A request, transfer outcome, or existing Cowrie close is mutually exclusive.
// Close supplies a timestamp for the observation lifetime, not a new event kind.
type ResearchSensorObservation struct {
	SessionID   string
	SrcIP       string
	TS          time.Time
	RequestMode string
	Transfer    ResearchTransferObservation
	Closed      bool
}

// ResearchRequestModeCounts counts accepted sessions, once per reported mode.
// Modes can overlap. Unavailable counts accepted sessions with no such report.
type ResearchRequestModeCounts struct {
	Exec, Shell, SFTP, Unavailable int
}

// ResearchTransferObservation is sensor-reported protocol evidence, not a
// capture-job outcome, local file check, or byte-completeness inference.
type ResearchTransferObservation struct {
	TS            time.Time
	Protocol      string
	Outcome       string
	DeclaredBytes *int64
	ReceivedBytes *int64
}

// ResearchTransferObservationCount counts one protocol/outcome pair regardless
// of the archive observation page size.
type ResearchTransferObservationCount struct {
	Protocol, Outcome string
	Observations      int
}

// ValidateResearchSensorObservation enforces the emitter vocabulary and field
// bounds. This is structural validation of a locally trusted source, not
// authentication of the log itself.
func ValidateResearchSensorObservation(o ResearchSensorObservation) error {
	if o.TS.IsZero() || o.TS.UTC().Year() < 1 || o.TS.UTC().Year() > 9999 {
		return fmt.Errorf("research sensor evidence: invalid timestamp")
	}
	if len(o.SessionID) == 0 || len(o.SessionID) > 512 || strings.TrimSpace(o.SessionID) != o.SessionID {
		return fmt.Errorf("research sensor evidence: invalid session")
	}
	for i := range len(o.SessionID) {
		if b := o.SessionID[i]; b < '!' || b > '~' {
			return fmt.Errorf("research sensor evidence: invalid session")
		}
	}
	if len(o.SrcIP) > 45 {
		return fmt.Errorf("research sensor evidence: invalid source address")
	}
	if ip, err := netip.ParseAddr(o.SrcIP); err != nil || ip.Zone() != "" {
		return fmt.Errorf("research sensor evidence: invalid source address")
	}
	t := o.Transfer
	if !t.TS.IsZero() {
		return fmt.Errorf("research sensor evidence: unexpected transfer timestamp")
	}
	if o.Closed || o.RequestMode != "" {
		if t != (ResearchTransferObservation{}) || o.Closed && o.RequestMode != "" {
			return fmt.Errorf("research sensor evidence: mixed evidence")
		}
		if o.Closed {
			return nil
		}
		switch o.RequestMode {
		case "exec", "shell", "sftp":
			return nil
		default:
			return fmt.Errorf("research sensor evidence: invalid request mode")
		}
	}
	if t.Protocol != "scp" && t.Protocol != "sftp" || t.Protocol == "sftp" && t.DeclaredBytes != nil {
		return fmt.Errorf("research sensor evidence: invalid transfer protocol or declared size")
	}
	for _, n := range [...]*int64{t.DeclaredBytes, t.ReceivedBytes} {
		if n != nil && *n < 0 {
			return fmt.Errorf("research sensor evidence: invalid byte count")
		}
	}
	switch t.Outcome {
	case "write_error":
		return nil
	case "length_matched":
		if t.Protocol == "scp" && t.ReceivedBytes != nil && t.DeclaredBytes != nil && *t.ReceivedBytes == *t.DeclaredBytes {
			return nil
		}
	case "partial":
		if t.Protocol == "scp" && t.ReceivedBytes != nil && (t.DeclaredBytes == nil || *t.ReceivedBytes < *t.DeclaredBytes) {
			return nil
		}
	case "quota", "closed_unknown":
		if t.Protocol == "sftp" {
			return nil
		}
	}
	return fmt.Errorf("research sensor evidence: invalid transfer outcome for protocol or byte counts")
}

func researchStoredBytes(n *int64) int64 {
	if n == nil {
		return -1
	}
	return *n
}

// RecordResearchSensorObservations records one replay-safe batch. It never
// writes to the regular event, actor, or capture ledgers.
func (s *Store) RecordResearchSensorObservations(ctx context.Context, observations []ResearchSensorObservation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(observations) == 0 {
		return nil
	}
	return s.WithTxContext(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO research_sensor_evidence
(session_id, kind, ts, value, outcome, declared_bytes, received_bytes, src_ip) VALUES (?,?,?,?,?,?,?,?)
ON CONFLICT DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, o := range observations {
			if err := ValidateResearchSensorObservation(o); err != nil {
				return err
			}
			kind, value := "transfer", o.Transfer.Protocol
			switch {
			case o.Closed:
				kind = "close"
			case o.RequestMode != "":
				kind, value = "request", o.RequestMode
			}
			if _, err := stmt.ExecContext(ctx, o.SessionID, kind, formatFixedUTC(o.TS), value, o.Transfer.Outcome,
				researchStoredBytes(o.Transfer.DeclaredBytes), researchStoredBytes(o.Transfer.ReceivedBytes), o.SrcIP); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) purgeResearchSensorEvidence(ctx context.Context, cutoff time.Time) error {
	const page = 1000
	key := formatFixedUTC(cutoff)
	for {
		var deleted int64
		err := s.WithTxContext(ctx, func(tx *sql.Tx) error {
			result, err := tx.ExecContext(ctx, `DELETE FROM research_sensor_evidence WHERE rowid IN
(SELECT rowid FROM research_sensor_evidence WHERE ts<? ORDER BY ts LIMIT ?)`, key, page)
			if err != nil {
				return err
			}
			deleted, err = result.RowsAffected()
			return err
		})
		if err != nil || deleted < page {
			return err
		}
	}
}

// An SCP observation can report a partial result without a representable
// declared length. Keep it separate from a measured shortfall.
const researchTransferDisplayOutcome = `CASE WHEN outcome='partial' AND declared_bytes=-1 THEN 'partial_unknown' ELSE outcome END`

func readResearchTransferObservations(ctx context.Context, tx *sql.Tx, sessionID string, limit int, out *ResearchArchive) error {
	counts, err := tx.QueryContext(ctx, `SELECT value, `+researchTransferDisplayOutcome+`, COUNT(*)
FROM research_sensor_evidence WHERE session_id=? AND kind='transfer'
GROUP BY 1,2 ORDER BY 1,2`, sessionID)
	if err != nil {
		return err
	}
	defer counts.Close()
	for counts.Next() {
		var c ResearchTransferObservationCount
		if err := counts.Scan(&c.Protocol, &c.Outcome, &c.Observations); err != nil {
			return err
		}
		out.TransferObservationCounts = append(out.TransferObservationCounts, c)
		out.TotalTransferObservations += c.Observations
	}
	if err := counts.Err(); err != nil || out.TotalTransferObservations == 0 {
		return err
	}

	rows, err := tx.QueryContext(ctx, `SELECT ts, value, outcome, NULLIF(declared_bytes,-1), NULLIF(received_bytes,-1)
FROM research_sensor_evidence WHERE session_id=? AND kind='transfer'
ORDER BY ts DESC, value DESC, outcome DESC, declared_bytes DESC, received_bytes DESC, src_ip DESC LIMIT ?`, sessionID, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var o ResearchTransferObservation
		var ts string
		if err := rows.Scan(&ts, &o.Protocol, &o.Outcome, &o.DeclaredBytes, &o.ReceivedBytes); err != nil {
			return err
		}
		o.TS, err = time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return fmt.Errorf("research transfer observation: %w", err)
		}
		out.TransferObservations = append(out.TransferObservations, o)
	}
	return rows.Err()
}
