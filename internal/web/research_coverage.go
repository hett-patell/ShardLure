package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

const (
	researchManifestMaxHours = 168
	researchCompareMaxBytes  = 1 << 20
	researchManifestMaxCount = 1 << 40
)

// researchSensorManifest is the only machine-importable research document.
// It carries aggregate counts from fully covered UTC hours and no IP, session,
// command, hash or other individual evidence.
type researchSensorManifest struct {
	researchManifestHeader
	Hours []researchManifestHour `json:"hours"`
}

type researchManifestHeader struct {
	Schema        string `json:"schema"`
	GeneratedAt   string `json:"generatedAt"`
	SensorID      string `json:"sensorId"`
	Epoch         string `json:"epoch"`
	Profile       string `json:"profile"`
	Version       string `json:"version"`       // ShardLure collector build
	CowrieVersion string `json:"cowrieVersion"` // actual honeypot version
	BucketSeconds int    `json:"bucketSeconds"`
}

type researchManifestHour researchHourWire[int64]

// The same wire keys are used to encode counts and to require their presence
// on decode (a nil pointer means absent or null, not an observed zero).
type researchHourWire[Count int64 | *int64] struct {
	Start                   string                 `json:"start"`
	CowrieConnected         Count                  `json:"cowrieConnected"`
	CowrieAccepted          Count                  `json:"cowrieAccepted"`
	CowrieCommands          Count                  `json:"cowrieCommands"`
	CowrieUploads           Count                  `json:"cowrieUploads"`
	CowrieNetworkDownloads  Count                  `json:"cowrieNetworkDownloads"`
	CowrieDownloadFailures  Count                  `json:"cowrieDownloadFailures"`
	CowrieRedirects         Count                  `json:"cowrieRedirects"`
	CowrieStdinWrites       Count                  `json:"cowrieStdinWrites"`
	CowrieUnclassifiedFiles Count                  `json:"cowrieUnclassifiedFiles"`
	CowrieTunnels           Count                  `json:"cowrieTunnels"`
	Yield                   *researchManifestYield `json:"yield,omitempty"`
}

// Imported hours must carry measured counts. Missing or null values cannot
// stand in for zero observations in a covered hour.
func (h *researchManifestHour) UnmarshalJSON(data []byte) error {
	var row researchHourWire[*int64]
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&row); err != nil {
		return err
	}
	if row.CowrieConnected == nil || row.CowrieAccepted == nil || row.CowrieCommands == nil ||
		row.CowrieUploads == nil || row.CowrieNetworkDownloads == nil || row.CowrieDownloadFailures == nil ||
		row.CowrieRedirects == nil || row.CowrieStdinWrites == nil || row.CowrieUnclassifiedFiles == nil || row.CowrieTunnels == nil {
		return errors.New("manifest hour is missing measured counts")
	}
	*h = researchManifestHour{Start: row.Start, CowrieConnected: *row.CowrieConnected,
		CowrieAccepted: *row.CowrieAccepted, CowrieCommands: *row.CowrieCommands,
		CowrieUploads: *row.CowrieUploads, CowrieNetworkDownloads: *row.CowrieNetworkDownloads,
		CowrieDownloadFailures: *row.CowrieDownloadFailures, CowrieRedirects: *row.CowrieRedirects,
		CowrieStdinWrites: *row.CowrieStdinWrites, CowrieUnclassifiedFiles: *row.CowrieUnclassifiedFiles,
		CowrieTunnels: *row.CowrieTunnels, Yield: row.Yield}
	return nil
}

// The unclassified file counter quantifies missing evidence, not an observed
// behavior: it cannot manufacture shared or union category-hours.
var researchBehaviorCategories = [...]string{"connect", "accepted", "command", "upload", "network download", "failed download", "local redirect", "local stdin write", "tunnel"}

func (h researchManifestHour) categoryCounts() [len(researchBehaviorCategories)]int64 {
	return [len(researchBehaviorCategories)]int64{h.CowrieConnected, h.CowrieAccepted, h.CowrieCommands,
		h.CowrieUploads, h.CowrieNetworkDownloads, h.CowrieDownloadFailures,
		h.CowrieRedirects, h.CowrieStdinWrites, h.CowrieTunnels}
}

func researchTagCell(tag string) string {
	if tag == "" {
		return "unknown"
	}
	return tag
}

func researchSlotState(points []store.ResearchCoveragePoint, expected int, source models.Source) (state, epoch string, samples, failures, skipped int, maxGap time.Duration) {
	epochs := make(map[string]struct{})
	byBucket := make(map[int64][]store.ResearchCoveragePoint)
	for _, point := range points {
		if point.Source != source {
			continue
		}
		byBucket[point.Bucket.Unix()] = append(byBucket[point.Bucket.Unix()], point)
		epochs[point.Epoch] = struct{}{}
		samples += point.Samples
		failures += point.Failures
		skipped += point.Skipped
		if point.MaxGap > maxGap {
			maxGap = point.MaxGap
		}
	}
	// Every expected bucket must have exactly one complete row. Counting
	// complete rows instead would let a duplicated epoch hide a missing bucket.
	unique := len(byBucket) == expected && expected > 0
	if unique {
		for _, rows := range byBucket {
			if len(rows) != 1 || !rows[0].Complete() {
				unique = false
				break
			}
		}
	}
	if failures > 0 {
		state = "gap"
	}
	if len(epochs) == 1 {
		for value := range epochs {
			epoch = value
		}
	} else if len(epochs) > 1 {
		epoch = "mixed"
	}
	if state == "gap" {
		return
	}
	if unique && len(epochs) == 1 {
		state = "covered"
		return
	}
	state = "unknown"
	return
}

type researchSlot struct {
	start, end time.Time
	source     models.Source
	state      string
	epoch      string
	samples    int
	failures   int
	skipped    int
	maxGap     time.Duration
}

func researchCoverageRows(points []store.ResearchCoveragePoint, since, until time.Time, resolution time.Duration) []researchSlot {
	expected := int(resolution / store.ResearchCoverageBucket)
	if expected < 1 {
		expected = 1
	}
	type coverageKey struct {
		bucket int64
		source models.Source
	}
	byKey := make(map[coverageKey][]store.ResearchCoveragePoint)
	for _, point := range points {
		key := coverageKey{bucket: point.Bucket.Unix(), source: point.Source}
		byKey[key] = append(byKey[key], point)
	}
	var out []researchSlot
	for start := since; start.Before(until); start = start.Add(resolution) {
		end := start.Add(resolution)
		for _, source := range []models.Source{models.SourceCowrie, models.SourceJournal} {
			var slotPoints []store.ResearchCoveragePoint
			for bucket := start; bucket.Before(end); bucket = bucket.Add(store.ResearchCoverageBucket) {
				slotPoints = append(slotPoints, byKey[coverageKey{bucket: bucket.Unix(), source: source}]...)
			}
			state, epoch, samples, failures, skipped, maxGap := researchSlotState(slotPoints, expected, source)
			out = append(out, researchSlot{start: start, end: end, source: source, state: state, epoch: epoch,
				samples: samples, failures: failures, skipped: skipped, maxGap: maxGap})
		}
	}
	return out
}

// handleResearchCoverage is GET /api/intel/research/coverage. It reports only
// collector-observed coverage by source; a quiet event hour and an unobserved
// hour never collapse to the same value.
func (s *Server) handleResearchCoverage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	since, until := researchWindow(r)
	resolution := time.Hour
	if until.Sub(since) <= 6*time.Hour {
		resolution = store.ResearchCoverageBucket
	}
	since = since.UTC().Truncate(resolution)
	until = until.UTC().Truncate(resolution)
	if !until.After(since) {
		until = since.Add(resolution)
	}
	points, err := s.st.ResearchCoverageBetween(r.Context(), since, until)
	if err != nil {
		httpError(w, "research coverage", err, http.StatusInternalServerError)
		return
	}
	meta := store.ResearchDeploymentMeta()
	slots := researchCoverageRows(points, since, until, resolution)

	sensor := researchTable{
		Title:   "Deployment tags",
		Columns: []string{"Sensor ID", "Epoch", "Profile", "Collector version", "Cowrie version", "Resolution (s)"},
		Rows: []researchRow{{Cells: []string{researchTagCell(meta.SensorID), researchTagCell(meta.Epoch),
			researchTagCell(meta.Profile), meta.Version, researchTagCell(meta.CowrieVersion),
			strconv.Itoa(int(resolution / time.Second))}}},
	}
	coverage := researchTable{
		Title:   "Collector coverage by source",
		Columns: []string{"Start (UTC)", "End (UTC)", "Source", "State", "Epoch", "Samples", "Known failures", "Parse skips (annotation)", "Max sample gap (s)"},
	}
	for _, slot := range slots {
		maxGap := ""
		if slot.maxGap > 0 {
			maxGap = strconv.Itoa(int(slot.maxGap / time.Second))
		}
		epoch := researchTagCell(slot.epoch)
		if slot.epoch == "" && slot.state == "covered" {
			epoch = "local (unset)"
		}
		coverage.Rows = append(coverage.Rows, researchRow{Cells: []string{
			researchTimeCell(slot.start), researchTimeCell(slot.end), string(slot.source), slot.state,
			epoch, strconv.Itoa(slot.samples), strconv.Itoa(slot.failures), strconv.Itoa(slot.skipped), maxGap,
		}})
	}

	type summary struct{ covered, gap, unknown int }
	summaries := map[models.Source]*summary{models.SourceCowrie: {}, models.SourceJournal: {}}
	for _, slot := range slots {
		item := summaries[slot.source]
		switch slot.state {
		case "covered":
			item.covered++
		case "gap":
			item.gap++
		default:
			item.unknown++
		}
	}
	summaryTable := researchTable{
		Title:   "Coverage totals",
		Columns: []string{"Source", "Covered slots", "Gap slots", "Unknown slots", "Window slots"},
	}
	for _, source := range []models.Source{models.SourceCowrie, models.SourceJournal} {
		item := summaries[source]
		summaryTable.Rows = append(summaryTable.Rows, researchRow{Cells: []string{
			string(source), strconv.Itoa(item.covered), strconv.Itoa(item.gap), strconv.Itoa(item.unknown),
			strconv.Itoa(item.covered + item.gap + item.unknown),
		}})
	}

	note := "Collector-observed coverage only. Covered means complete samples in one epoch; gap means a confirmed collector failure; unknown means missing samples, restart, partial bracket or an epoch boundary. Event volume and historical backfill never create covered time. Cowrie coverage means a successful live read of an existing configured JSON log, not listener reachability. Journal coverage means follower progress or new journal ingestion, not sshd reachability or historical journal completeness. Parse skips are annotation only: Cowrie eventids the collector intentionally ignores are counted there."
	writeResearch(w, researchResponse{Note: note, Tables: []researchTable{sensor, coverage, summaryTable}})
}

func researchAlignedHourWindow(since, until time.Time) (time.Time, time.Time) {
	since = since.UTC().Truncate(time.Hour)
	until = until.UTC().Truncate(time.Hour)
	if until.Sub(since) > researchManifestMaxHours*time.Hour {
		since = until.Add(-researchManifestMaxHours * time.Hour)
	}
	return since, until
}

// researchSensorManifest builds the bounded aggregate export. A declined hour
// is omitted rather than represented as a quiet one; only complete hours in the
// declared epoch are eligible.
func (s *Server) researchSensorManifest(ctx context.Context, meta store.ResearchDeployment, since, until time.Time) (researchSensorManifest, error) {
	since, until = researchAlignedHourWindow(since, until)
	manifest := researchSensorManifest{
		researchManifestHeader: researchManifestHeader{
			Schema: store.ResearchSensorSchema, GeneratedAt: time.Now().UTC().Format(time.RFC3339),
			SensorID: meta.SensorID, Epoch: meta.Epoch, Profile: meta.Profile,
			Version: meta.Version, CowrieVersion: meta.CowrieVersion, BucketSeconds: store.ResearchCoverageBucketSeconds,
		},
		Hours: make([]researchManifestHour, 0),
	}
	if !until.After(since) {
		return manifest, nil
	}
	points, err := s.st.ResearchCoverageBetween(ctx, since, until)
	if err != nil {
		return manifest, err
	}
	byHour := make(map[int64][]store.ResearchCoveragePoint)
	for _, point := range points {
		if point.Source != models.SourceCowrie {
			continue
		}
		hour := point.Bucket.UTC().Truncate(time.Hour).Unix()
		byHour[hour] = append(byHour[hour], point)
	}
	var coveredHours []time.Time
	for start := since; start.Before(until); start = start.Add(time.Hour) {
		slots := byHour[start.Unix()]
		if len(slots) != 12 {
			continue
		}
		ok := true
		for _, slot := range slots {
			if slot.Epoch != meta.Epoch || !slot.Complete() {
				ok = false
				break
			}
		}
		if ok {
			coveredHours = append(coveredHours, start)
		}
	}
	if len(coveredHours) == 0 {
		return manifest, nil
	}
	activitySince := coveredHours[0]
	activityUntil := coveredHours[len(coveredHours)-1].Add(time.Hour)
	if activityUntil.Sub(activitySince) > store.ResearchCoverageMaxWindow {
		activityUntil = activitySince.Add(store.ResearchCoverageMaxWindow)
	}
	activity, err := s.st.ResearchHourActivityBetween(ctx, activitySince, activityUntil)
	if err != nil {
		return manifest, err
	}
	yield, err := s.st.ResearchHourYieldBetween(ctx, activitySince, activityUntil)
	if err != nil {
		return manifest, err
	}
	byYield := make(map[int64]store.ResearchHourYield, len(yield))
	for _, item := range yield {
		byYield[item.Start.Unix()] = item
	}
	byActivity := make(map[int64]store.ResearchHourActivity, len(activity))
	for _, item := range activity {
		byActivity[item.Start.Unix()] = item
	}
	for _, start := range coveredHours {
		item := byActivity[start.Unix()]
		y := byYield[start.Unix()]
		manifest.Hours = append(manifest.Hours, researchManifestHour{
			Start:           start.Format(time.RFC3339),
			CowrieConnected: item.Cowrie.Connected, CowrieAccepted: item.Cowrie.Accepted,
			CowrieCommands: item.Cowrie.Commands, CowrieTunnels: item.Cowrie.Tunnels,
			CowrieUploads: item.Cowrie.Uploads, CowrieNetworkDownloads: item.Cowrie.NetworkDownloads,
			CowrieDownloadFailures: item.Cowrie.DownloadFailures, CowrieRedirects: item.Cowrie.Redirects,
			CowrieStdinWrites: item.Cowrie.StdinWrites, CowrieUnclassifiedFiles: item.Cowrie.UnclassifiedFiles,
			Yield: &researchManifestYield{NewArchiveHashes: y.NewArchiveHashes, Bazaar: y.Bazaar, URLhaus: y.URLhaus, ThreatFox: y.ThreatFox},
		})
	}
	return manifest, nil
}

// handleResearchSensorExport is GET /api/intel/research/sensor-export. It
// emits only the aggregate manifest; deployment tags are explicit operator
// values, never derived from configuration content or secrets.
func (s *Server) handleResearchSensorExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.researchRequireToken(w, r) {
		return
	}
	meta := store.ResearchDeploymentMeta()
	if !meta.Complete() {
		http.Error(w, "Sensor export requires "+store.ResearchSensorIDEnv+", "+store.ResearchEpochEnv+", "+
			store.ResearchProfileEnv+" and "+store.ResearchCowrieVersionEnv+" to be set to bounded operator tags.", http.StatusConflict)
		return
	}
	since, until := researchWindow(r)
	manifest, err := s.researchSensorManifest(r.Context(), meta, since, until)
	if err != nil {
		httpError(w, "research sensor export", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(manifest); err != nil && !errors.Is(err, context.Canceled) {
		logOperationError("research sensor export", err)
	}
}

func researchManifestCountOK(n int64) bool {
	return n >= 0 && n <= researchManifestMaxCount
}

// validateResearchManifest checks a decoded v2 document. The compare handler
// selects that schema before decoding the version-specific hour fields.
func validateResearchManifest(manifest *researchSensorManifest) error {
	if manifest.BucketSeconds != store.ResearchCoverageBucketSeconds {
		return errors.New("unsupported coverage bucket")
	}
	if _, err := time.Parse(time.RFC3339, manifest.GeneratedAt); err != nil {
		return errors.New("invalid generatedAt")
	}
	if tag, ok := store.NormalizeResearchTag(manifest.SensorID); !ok || tag != manifest.SensorID || tag == "" {
		return errors.New("invalid sensor id")
	}
	if tag, ok := store.NormalizeResearchTag(manifest.Epoch); !ok || tag != manifest.Epoch || tag == "" {
		return errors.New("invalid epoch")
	}
	if tag, ok := store.NormalizeResearchTag(manifest.Profile); !ok || tag != manifest.Profile || tag == "" {
		return errors.New("invalid profile")
	}
	if tag, ok := store.NormalizeResearchVersion(manifest.Version); !ok || tag != manifest.Version {
		return errors.New("invalid version")
	}
	if tag, ok := store.NormalizeResearchTag(manifest.CowrieVersion); !ok || tag != manifest.CowrieVersion {
		return errors.New("invalid cowrie version")
	}
	if manifest.Hours == nil {
		return errors.New("hours must be an array")
	}
	if len(manifest.Hours) > researchManifestMaxHours {
		return errors.New("too many hours")
	}
	var previous string
	for i := range manifest.Hours {
		hour := manifest.Hours[i]
		parsed, err := time.Parse(time.RFC3339, hour.Start)
		if err != nil || parsed.UTC().Format(time.RFC3339) != hour.Start ||
			parsed.Minute() != 0 || parsed.Second() != 0 || parsed.Nanosecond() != 0 {
			return errors.New("invalid hour start")
		}
		if i > 0 && hour.Start <= previous {
			return errors.New("hours must be ascending and unique")
		}
		previous = hour.Start
		if !researchManifestCountOK(hour.CowrieUnclassifiedFiles) {
			return errors.New("invalid unclassified file count")
		}
		for _, count := range hour.categoryCounts() {
			if !researchManifestCountOK(count) {
				return errors.New("invalid count")
			}
		}
	}
	return nil
}

func researchCategoryOverlap(local, remote researchManifestHour) (shared, localOnly, remoteOnly int) {
	l, r := local.categoryCounts(), remote.categoryCounts()
	for i := range l {
		switch {
		case l[i] > 0 && r[i] > 0:
			shared++
		case l[i] > 0:
			localOnly++
		case r[i] > 0:
			remoteOnly++
		}
	}
	return
}

func researchRate(total int64, hours int) string {
	if hours <= 0 {
		return ""
	}
	return strconv.FormatFloat(float64(total)/float64(hours), 'f', 2, 64)
}

// handleResearchSensorCompare is POST /api/intel/research/sensor-compare. It
// reads one operator-selected JSON manifest from the request body, validates it
// strictly, and compares it with this sensor's covered hours. Nothing is
// persisted or fetched from the network.
func (s *Server) handleResearchSensorCompare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.researchRequireToken(w, r) {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, researchCompareMaxBytes)
	// Read the version before decoding its hour shape, even when hours is
	// the first JSON member. A legacy aggregate cannot be split after export.
	var envelope struct {
		researchManifestHeader
		Hours json.RawMessage `json:"hours"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "manifest exceeds the 1 MiB limit", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid JSON manifest", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "manifest exceeds the 1 MiB limit", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "manifest must contain one JSON document", http.StatusBadRequest)
		return
	}
	if envelope.Schema == "shardlure.research.sensor/v1" {
		http.Error(w, "Snapshot schema mismatch: v1 grouped network downloads, local writes, failed attempts and unknown files. Upgrade the source sensor and re-export a v2 snapshot; v1 totals cannot be split.", http.StatusUnprocessableEntity)
		return
	}
	if envelope.Schema != store.ResearchSensorSchema {
		http.Error(w, "invalid manifest: unsupported snapshot schema (expected "+store.ResearchSensorSchema+")", http.StatusBadRequest)
		return
	}
	imported := researchSensorManifest{researchManifestHeader: envelope.researchManifestHeader}
	if err := json.Unmarshal(envelope.Hours, &imported.Hours); err != nil {
		http.Error(w, "invalid v2 manifest hours: expected measured counts for all behavior and file classes", http.StatusBadRequest)
		return
	}
	if err := validateResearchManifest(&imported); err != nil {
		http.Error(w, "invalid manifest: "+err.Error(), http.StatusBadRequest)
		return
	}
	local := store.ResearchDeploymentMeta()
	if !local.Complete() {
		http.Error(w, "Sensor comparison requires "+store.ResearchSensorIDEnv+", "+store.ResearchEpochEnv+", "+
			store.ResearchProfileEnv+" and "+store.ResearchCowrieVersionEnv+" to be set to bounded operator tags.", http.StatusConflict)
		return
	}
	if imported.SensorID == local.SensorID {
		http.Error(w, "identity collision: imported and local sensor IDs are identical", http.StatusUnprocessableEntity)
		return
	}
	variants := r.URL.Query().Get("mode") == "variants"
	if imported.Epoch != local.Epoch || (!variants && imported.Profile != local.Profile) {
		http.Error(w, "manifests are not comparable: epoch and profile must match unless comparing test variants in the same epoch", http.StatusUnprocessableEntity)
		return
	}
	if variants && (imported.Profile == local.Profile || imported.Version != local.Version) {
		http.Error(w, "test variants must have distinct profiles and the same collector build", http.StatusUnprocessableEntity)
		return
	}
	if imported.CowrieVersion != local.CowrieVersion {
		http.Error(w, "manifests are not comparable: Cowrie versions must match", http.StatusUnprocessableEntity)
		return
	}

	since, until := researchWindow(r)
	localManifest, err := s.researchSensorManifest(r.Context(), local, since, until)
	if err != nil {
		httpError(w, "research sensor compare", err, http.StatusInternalServerError)
		return
	}
	localHours := make(map[string]researchManifestHour, len(localManifest.Hours))
	for _, hour := range localManifest.Hours {
		localHours[hour.Start] = hour
	}
	var common []researchManifestHour
	var commonRemote []researchManifestHour
	for _, hour := range imported.Hours {
		if match, ok := localHours[hour.Start]; ok {
			common = append(common, match)
			commonRemote = append(commonRemote, hour)
		}
	}

	sensors := researchTable{
		Title:   "Sensor metadata",
		Columns: []string{"Role", "Sensor ID", "Epoch", "Profile", "Collector version", "Cowrie version"},
		Rows: []researchRow{
			{Cells: []string{"local", local.SensorID, local.Epoch, local.Profile, local.Version, local.CowrieVersion}},
			{Cells: []string{"imported", imported.SensorID, imported.Epoch, imported.Profile, imported.Version, imported.CowrieVersion}},
		},
	}
	comparable := researchTable{
		Title:   "Aligned covered hours",
		Columns: []string{"Hour (UTC)", "Local connected", "Imported connected", "Local commands", "Imported commands", "Shared categories", "Local-only categories", "Imported-only categories"},
	}
	var totalShared, totalLocalOnly, totalRemoteOnly int
	categoryLocal := make([]int, len(researchBehaviorCategories))
	categoryRemote := make([]int, len(researchBehaviorCategories))
	categoryShared := make([]int, len(researchBehaviorCategories))
	var totalLocalConnected, totalRemoteConnected, totalLocalCommands, totalRemoteCommands int64
	for i := range common {
		shared, localOnly, remoteOnly := researchCategoryOverlap(common[i], commonRemote[i])
		totalShared += shared
		totalLocalOnly += localOnly
		totalRemoteOnly += remoteOnly
		totalLocalConnected += common[i].CowrieConnected
		totalRemoteConnected += commonRemote[i].CowrieConnected
		totalLocalCommands += common[i].CowrieCommands
		totalRemoteCommands += commonRemote[i].CowrieCommands
		localCounts, remoteCounts := common[i].categoryCounts(), commonRemote[i].categoryCounts()
		for c := range researchBehaviorCategories {
			localCount := localCounts[c]
			remoteCount := remoteCounts[c]
			if localCount > 0 {
				categoryLocal[c]++
			}
			if remoteCount > 0 {
				categoryRemote[c]++
			}
			if localCount > 0 && remoteCount > 0 {
				categoryShared[c]++
			}
		}
		comparable.Rows = append(comparable.Rows, researchRow{Cells: []string{
			common[i].Start, strconv.FormatInt(common[i].CowrieConnected, 10), strconv.FormatInt(commonRemote[i].CowrieConnected, 10),
			strconv.FormatInt(common[i].CowrieCommands, 10), strconv.FormatInt(commonRemote[i].CowrieCommands, 10),
			strconv.Itoa(shared), strconv.Itoa(localOnly), strconv.Itoa(remoteOnly),
		}})
	}
	if len(comparable.Rows) > researchManifestMaxHours {
		comparable.Rows = comparable.Rows[:researchManifestMaxHours]
	}
	overlap := researchTable{
		Title:   "Coarse behavior overlap",
		Columns: []string{"Category", "Local hours", "Imported hours", "Shared hours"},
	}
	for c, category := range researchBehaviorCategories {
		overlap.Rows = append(overlap.Rows, researchRow{Cells: []string{
			category, strconv.Itoa(categoryLocal[c]), strconv.Itoa(categoryRemote[c]), strconv.Itoa(categoryShared[c]),
		}})
	}
	hours := len(common)
	totals := researchTable{
		Title: "Comparable totals",
		Columns: []string{"Comparable hours", "Covered seconds", "Local connected/hour", "Imported connected/hour",
			"Local commands/hour", "Imported commands/hour", "Shared category-hours", "Union category-hours"},
		Rows: []researchRow{{Cells: []string{
			strconv.Itoa(hours), strconv.Itoa(hours * 3600), researchRate(totalLocalConnected, hours), researchRate(totalRemoteConnected, hours),
			researchRate(totalLocalCommands, hours), researchRate(totalRemoteCommands, hours),
			strconv.Itoa(totalShared), strconv.Itoa(totalShared + totalLocalOnly + totalRemoteOnly),
		}}},
	}
	note := "Aggregate overlap uses only shared covered UTC hours. File categories count distinct sessions per hour, not files or archive receipts. Unclassified file events do not contribute to behavior overlap. Rates are descriptive; two sensors do not prove cause. No identifiers or raw evidence are imported or persisted."
	if variants {
		note += " Test variants use different profiles in the same experiment epoch. Compare the intended change only; address space and campaigns can still bias results."
	}
	if local.Version != imported.Version {
		note += " Collector builds differ (local " + local.Version + ", imported " + imported.Version + "); rates are descriptive only."
	}
	if hours == 0 {
		note += " No aligned covered hour was available; no incidence comparison was made."
	}
	tables := []researchTable{sensors, comparable, overlap, totals}
	if yield, matched := researchYieldTable(common, commonRemote); matched > 0 {
		tables = append(tables, yield)
		note += " Evidence yield uses " + strconv.Itoa(matched) + " covered hour(s) with yield on both sensors. Archives are not a completeness or vetting verdict. New contribution receipts reflect upload timing and provider decisions, not necessarily the hour a bot connected."
	} else if hours > 0 {
		note += " No aligned hour contains evidence-yield counts on both sensors."
	}
	writeResearch(w, researchResponse{Note: note, Tables: tables})
}
