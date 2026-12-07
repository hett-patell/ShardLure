package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/networkshard/shardlure/internal/intel/bazaar"
	"github.com/networkshard/shardlure/internal/safefile"
	"github.com/networkshard/shardlure/internal/store"
)

const researchArchiveSampleLimit = 64

func (s *Server) handleResearchArchiveIntegrity(w http.ResponseWriter, r *http.Request) {
	since, until := researchWindow(r)
	rows, err := s.st.ResearchArchiveSamples(r.Context(), since, until, researchArchiveSampleLimit+1)
	if err != nil {
		httpError(w, "research archive integrity", err, http.StatusInternalServerError)
		return
	}
	more := len(rows) > researchArchiveSampleLimit
	if more {
		rows = rows[:researchArchiveSampleLimit]
	}
	var root *safefile.Root
	if s.evidenceDir != "" && len(rows) != 0 {
		root, _ = safefile.OpenRoot(filepath.Join(s.evidenceDir, "cowrie"))
		if root != nil {
			defer root.Close()
		}
	}
	counts := make(map[string]int)
	samples := researchTable{Title: "Archive sample", Columns: []string{"SHA-256", "Recorded bytes", "Archive time (UTC)", "ELF check"}}
	for _, row := range rows {
		if r.Context().Err() != nil {
			return
		}
		status := researchArchiveIntegrity(root, row)
		counts[status]++
		samples.Rows = append(samples.Rows, researchRow{Cells: []string{row.SHA256, strconv.FormatInt(row.Size, 10), researchTimeCell(row.Archived), status}})
	}
	summary := researchTable{Title: "File completeness in this sample", Columns: []string{"Result", "Distinct hashes"}}
	for _, state := range []string{"Truncated ELF", "ELF: no truncation detected", "ELF: unreadable structure", "Not ELF", "File unavailable", "Archived size differs", "Outside inspection size limit"} {
		summary.Rows = append(summary.Rows, researchRow{Cells: []string{state, strconv.Itoa(counts[state])}})
	}
	note := fmt.Sprintf("Inspected records for the newest %d distinct Cowrie archive hashes in the selected window. This checks retained ELF structure, not transfer success, hash integrity, or share eligibility. A missing file is unknown, not complete.", len(rows))
	if more {
		note += " Older archive results were not inspected; this is not a rate for the entire window."
	}
	if len(rows) == 0 {
		note = "No Cowrie archives were recorded in the selected window. There is nothing to inspect."
	}
	writeResearch(w, researchResponse{Note: note, Tables: []researchTable{summary, samples}})
}

func researchArchiveIntegrity(root *safefile.Root, row store.ArchiveSample) string {
	if root == nil {
		return "File unavailable"
	}
	f, err := root.OpenRegular(row.SHA256)
	if err != nil {
		return "File unavailable"
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return "File unavailable"
	}
	if stat.Size() != row.Size {
		return "Archived size differs"
	}
	if row.Size > 64<<20 {
		return "Outside inspection size limit"
	}
	var magic [4]byte
	if _, err := f.ReadAt(magic[:], 0); err != nil || magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		if err != nil && row.Size >= int64(len(magic)) {
			return "File unavailable"
		}
		return "Not ELF"
	}
	cls, err := bazaar.ClassifyFile(f)
	switch {
	case err != nil:
		return "File unavailable"
	case cls.Truncated:
		return "Truncated ELF"
	case cls.HeaderMalformed:
		return "ELF: unreadable structure"
	default:
		return "ELF: no truncation detected"
	}
}

// Per-hour optional data lets pre-yield manifests still compare observation
// counts without ever treating missing evidence as a measured zero.
type researchManifestYield struct {
	NewArchiveHashes int64 `json:"newArchiveHashes"`
	Bazaar           int64 `json:"bazaar"`
	URLhaus          int64 `json:"urlhaus"`
	ThreatFox        int64 `json:"threatFox"`
}

func (y *researchManifestYield) UnmarshalJSON(data []byte) error {
	var in struct {
		NewArchiveHashes *int64 `json:"newArchiveHashes"`
		Bazaar           *int64 `json:"bazaar"`
		URLhaus          *int64 `json:"urlhaus"`
		ThreatFox        *int64 `json:"threatFox"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		return err
	}
	if in.NewArchiveHashes == nil || in.Bazaar == nil || in.URLhaus == nil || in.ThreatFox == nil {
		return errors.New("yield is missing measured counts")
	}
	*y = researchManifestYield{*in.NewArchiveHashes, *in.Bazaar, *in.URLhaus, *in.ThreatFox}
	for _, count := range y.values() {
		if !researchManifestCountOK(count) {
			return errors.New("invalid yield count")
		}
	}
	return nil
}

func (y researchManifestYield) values() [4]int64 {
	return [4]int64{y.NewArchiveHashes, y.Bazaar, y.URLhaus, y.ThreatFox}
}

func researchYieldTable(local, remote []researchManifestHour) (researchTable, int) {
	table := researchTable{Title: "Evidence yield in matched hours", Columns: []string{"Evidence", "Local count", "Imported count", "Local per 1,000 connections", "Imported per 1,000 connections"}}
	var totalLocal, totalRemote [4]int64
	var connLocal, connRemote int64
	var matched int
	for i := range local {
		if local[i].Yield == nil || remote[i].Yield == nil {
			continue
		}
		matched++
		connLocal += local[i].CowrieConnected
		connRemote += remote[i].CowrieConnected
		lv, rv := local[i].Yield.values(), remote[i].Yield.values()
		for j := range lv {
			totalLocal[j] += lv[j]
			totalRemote[j] += rv[j]
		}
	}
	if matched == 0 {
		return table, 0
	}
	rate := func(count, connections int64) string {
		if connections == 0 {
			return "—"
		}
		return strconv.FormatFloat(1000*float64(count)/float64(connections), 'f', 2, 64)
	}
	for i, label := range []string{"First retained Cowrie archive hashes", "New MalwareBazaar samples", "New URLhaus URLs", "New ThreatFox IOCs"} {
		table.Rows = append(table.Rows, researchRow{Cells: []string{label, strconv.FormatInt(totalLocal[i], 10), strconv.FormatInt(totalRemote[i], 10), rate(totalLocal[i], connLocal), rate(totalRemote[i], connRemote)}})
	}
	return table, matched
}

func researchTransferOutcomeLabel(state string) string {
	switch state {
	case "length_matched":
		return "Declared length received"
	case "partial":
		return "Shorter than declared"
	case "quota":
		return "Transfer quota reached"
	case "write_error":
		return "Write failed"
	case "closed_unknown":
		return "Closed; expected length unknown"
	default:
		return "Unknown"
	}
}

func researchOptionalBytes(n *int64) string {
	if n == nil {
		return "—"
	}
	return strconv.FormatInt(*n, 10)
}

func researchWireTransfers(archive store.ResearchArchive) (researchTable, researchTable) {
	summary := researchTable{Title: "Wire outcome counts", Columns: []string{"Protocol", "Outcome", "Observations"}}
	for _, row := range archive.TransferObservationCounts {
		summary.Rows = append(summary.Rows, researchRow{Cells: []string{row.Protocol, researchTransferOutcomeLabel(row.Outcome), strconv.Itoa(row.Observations)}})
	}
	detail := researchTable{Title: "Observed upload outcomes", Columns: []string{"Time (UTC)", "Protocol", "Outcome", "Declared bytes", "Received bytes"}}
	for _, row := range archive.TransferObservations {
		detail.Rows = append(detail.Rows, researchRow{Cells: []string{row.TS.UTC().Format(time.RFC3339Nano), row.Protocol, researchTransferOutcomeLabel(row.Outcome), researchOptionalBytes(row.DeclaredBytes), researchOptionalBytes(row.ReceivedBytes)}})
	}
	return summary, detail
}
