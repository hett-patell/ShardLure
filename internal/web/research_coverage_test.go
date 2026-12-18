package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func setResearchTags(t *testing.T, sensor, epoch, profile, cowrie string) {
	t.Helper()
	t.Setenv(store.ResearchSensorIDEnv, sensor)
	t.Setenv(store.ResearchEpochEnv, epoch)
	t.Setenv(store.ResearchProfileEnv, profile)
	t.Setenv(store.ResearchCowrieVersionEnv, cowrie)
}

func recordResearchHourSource(t *testing.T, st *store.Store, start time.Time, source models.Source, epoch, recorder string) {
	t.Helper()
	for bucket := range 12 {
		samples := make([]store.ResearchCoverageSample, 0, 60)
		for i := range 60 {
			samples = append(samples, store.ResearchCoverageSample{
				At:     start.Add(time.Duration(bucket)*store.ResearchCoverageBucket + time.Duration(i)*5*time.Second),
				Source: source, Epoch: epoch, Recorder: recorder, OK: true,
			})
		}
		if err := st.RecordResearchCoverage(context.Background(), samples); err != nil {
			t.Fatalf("record research hour: %v", err)
		}
	}
}

func recordResearchHour(t *testing.T, st *store.Store, start time.Time, epoch, recorder string) {
	t.Helper()
	recordResearchHourSource(t, st, start, models.SourceCowrie, epoch, recorder)
}

func researchCoveredEvent(t *testing.T, st *store.Store, at time.Time, session string) {
	t.Helper()
	if err := st.InsertEvent(&models.Event{TS: at, Source: models.SourceCowrie, Kind: models.KindConnect,
		SrcIP: "198.51.100.10", SessionID: session, ActorID: "cowrie:" + session}); err != nil {
		t.Fatal(err)
	}
}

func researchTableByTitle(t *testing.T, resp researchResponse, title string) researchTable {
	t.Helper()
	for _, table := range resp.Tables {
		if table.Title == title {
			return table
		}
	}
	t.Fatalf("table %q missing from %+v", title, resp.Tables)
	return researchTable{}
}

func TestResearchCoverageHandlerQuietGapUnknown(t *testing.T) {
	s := newIntelTestServer(t, nil)
	setResearchTags(t, "sensor-a", "epoch-a", "ssh-cowrie", "3.1.8")
	now := time.Now().UTC()
	covered := now.Truncate(time.Hour).Add(-4 * time.Hour)
	gap := covered.Add(time.Hour)
	unknown := gap.Add(time.Hour)
	recordResearchHour(t, s.st, covered, "epoch-a", "recorder-a")
	recordResearchHour(t, s.st, gap, "epoch-a", "recorder-a")
	if err := s.st.RecordResearchCoverage(context.Background(), []store.ResearchCoverageSample{{
		At: gap.Add(2 * time.Minute), Source: models.SourceCowrie, Epoch: "epoch-a", Recorder: "recorder-a", OK: false,
	}}); err != nil {
		t.Fatal(err)
	}
	// Event volume in an unobserved hour must not turn it into covered time.
	researchCoveredEvent(t, s.st, unknown.Add(10*time.Minute), "unobserved-volume")

	rec := httptest.NewRecorder()
	s.handleResearchCoverage(rec, httptest.NewRequest(http.MethodGet, "/api/intel/research/coverage?window=12", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	table := researchTableByTitle(t, resp, "Collector coverage by source")
	states := map[string]string{}
	for _, row := range table.Rows {
		if len(row.Cells) < 4 || row.Cells[2] != string(models.SourceCowrie) {
			continue
		}
		states[row.Cells[0]] = row.Cells[3]
	}
	if got := states[researchTimeCell(covered)]; got != "covered" {
		t.Fatalf("quiet hour state = %q (%s)", got, rec.Body.String())
	}
	if got := states[researchTimeCell(gap)]; got != "gap" {
		t.Fatalf("failed hour state = %q", got)
	}
	if got := states[researchTimeCell(unknown)]; got != "unknown" {
		t.Fatalf("empty hour state = %q", got)
	}

	// The quiet hour has no events yet is covered; event volume is not health.
	quiet := researchTableByTitle(t, resp, "Collector coverage by source")
	for _, row := range quiet.Rows {
		if row.Cells[0] == researchTimeCell(covered) && row.Cells[2] == string(models.SourceCowrie) &&
			row.Cells[5] == "0" {
			t.Fatalf("covered row has no samples: %+v", row)
		}
	}
	summary := researchTableByTitle(t, resp, "Coverage totals")
	if len(summary.Rows) != 2 || summary.Rows[0].Cells[1] == "0" {
		t.Fatalf("coverage totals = %+v", summary.Rows)
	}
}

func TestResearchCoverageHandlerKeepsSourcesSeparate(t *testing.T) {
	s := newIntelTestServer(t, nil)
	setResearchTags(t, "sensor-a", "epoch-a", "ssh-cowrie", "3.1.8")
	now := time.Now().UTC()
	healthy := now.Truncate(time.Hour).Add(-4 * time.Hour)
	failed := healthy.Add(time.Hour)
	absent := failed.Add(time.Hour)
	recordResearchHour(t, s.st, healthy, "epoch-a", "recorder-a")
	recordResearchHour(t, s.st, failed, "epoch-a", "recorder-a")
	recordResearchHourSource(t, s.st, failed, models.SourceJournal, "epoch-a", "recorder-a")
	if err := s.st.RecordResearchCoverage(context.Background(), []store.ResearchCoverageSample{{
		At: failed.Add(2 * time.Minute), Source: models.SourceJournal, Epoch: "epoch-a", Recorder: "recorder-a", OK: false,
	}}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.handleResearchCoverage(rec, httptest.NewRequest(http.MethodGet, "/api/intel/research/coverage?window=12", nil))
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	table := researchTableByTitle(t, resp, "Collector coverage by source")
	states := map[string]string{}
	for _, row := range table.Rows {
		states[row.Cells[0]+"/"+row.Cells[2]] = row.Cells[3]
	}
	if got := states[researchTimeCell(healthy)+"/"+string(models.SourceCowrie)]; got != "covered" {
		t.Fatalf("cowrie state = %q", got)
	}
	if got := states[researchTimeCell(healthy)+"/"+string(models.SourceJournal)]; got != "unknown" {
		t.Fatalf("journal inherited cowrie coverage: %q", got)
	}
	if got := states[researchTimeCell(failed)+"/"+string(models.SourceCowrie)]; got != "covered" {
		t.Fatalf("cowrie gap leaked into journal test setup: %q", got)
	}
	if got := states[researchTimeCell(failed)+"/"+string(models.SourceJournal)]; got != "gap" {
		t.Fatalf("journal gap state = %q", got)
	}
	if got := states[researchTimeCell(absent)+"/"+string(models.SourceJournal)]; got != "unknown" {
		t.Fatalf("absent journal state = %q", got)
	}
}

func TestResearchCoverageHandlerEpochBoundaryIsUnknown(t *testing.T) {
	s := newIntelTestServer(t, nil)
	t.Setenv(store.ResearchEpochEnv, "epoch-b")
	now := time.Now().UTC()
	start := now.Truncate(time.Hour).Add(-3 * time.Hour)
	recordResearchHour(t, s.st, start, "epoch-a", "recorder-a")
	recordResearchHour(t, s.st, start, "epoch-b", "recorder-a")

	rec := httptest.NewRecorder()
	s.handleResearchCoverage(rec, httptest.NewRequest(http.MethodGet, "/api/intel/research/coverage?window=12", nil))
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	table := researchTableByTitle(t, resp, "Collector coverage by source")
	for _, row := range table.Rows {
		if row.Cells[0] == researchTimeCell(start) && row.Cells[2] == string(models.SourceCowrie) {
			if row.Cells[3] != "unknown" {
				t.Fatalf("mixed-epoch row = %+v, want unknown", row)
			}
			return
		}
	}
	t.Fatalf("mixed-epoch row missing: %+v", table.Rows)
}

func TestResearchSensorExportRequiresTagsAndEmitsBoundedManifest(t *testing.T) {
	const token = "export-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "", "", "", "")
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour).Add(-2 * time.Hour)
	recordResearchHour(t, s.st, hour, "epoch-a", "recorder-a")
	researchCoveredEvent(t, s.st, hour.Add(10*time.Minute), "session-1")

	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/intel/research/sensor-export?window=24", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	s.routes().ServeHTTP(rec, r)
	if rec.Code != http.StatusConflict {
		t.Fatalf("missing tags status = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	setResearchTags(t, "sensor-a", "epoch-a", "ssh-cowrie", "3.1.8")
	rec = httptest.NewRecorder()
	s.routes().ServeHTTP(rec, r.Clone(r.Context()))
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var manifest researchSensorManifest
	if err := json.Unmarshal(rec.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Schema != store.ResearchSensorSchema || manifest.SensorID != "sensor-a" ||
		manifest.Epoch != "epoch-a" || manifest.Profile != "ssh-cowrie" ||
		manifest.CowrieVersion != "3.1.8" || manifest.BucketSeconds != store.ResearchCoverageBucketSeconds {
		t.Fatalf("manifest = %+v", manifest)
	}
	if len(manifest.Hours) != 1 || manifest.Hours[0].Start != hour.Format(time.RFC3339) ||
		manifest.Hours[0].CowrieConnected != 1 {
		t.Fatalf("manifest hours = %+v", manifest.Hours)
	}
	for _, forbidden := range []string{"sessionId", "srcIp", "sha256", "password"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("export leaked %q: %s", forbidden, rec.Body.String())
		}
	}
}

func researchTestManifest(sensor, epoch, profile, cowrieVersion string, hours ...researchManifestHour) researchSensorManifest {
	return researchSensorManifest{
		researchManifestHeader: researchManifestHeader{
			Schema: store.ResearchSensorSchema, GeneratedAt: time.Now().UTC().Format(time.RFC3339),
			SensorID: sensor, Epoch: epoch, Profile: profile, Version: "test-build", CowrieVersion: cowrieVersion,
			BucketSeconds: store.ResearchCoverageBucketSeconds,
		},
		Hours: hours,
	}
}

func postResearchCompare(t *testing.T, s *Server, token string, body []byte, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/intel/research/sensor-compare?window=24", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.handleResearchSensorCompare(rec, req)
	return rec
}

func TestResearchSensorCompareAlignedHoursAndOverlap(t *testing.T) {
	const token = "compare-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "sensor-local", "epoch-a", "ssh-cowrie", "3.1.8")
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour).Add(-3 * time.Hour)
	recordResearchHour(t, s.st, hour, "epoch-a", "recorder-a")
	researchCoveredEvent(t, s.st, hour.Add(5*time.Minute), "local-1")
	if err := s.st.InsertEvent(&models.Event{TS: hour.Add(6 * time.Minute), Source: models.SourceCowrie,
		Kind: models.KindCommand, SrcIP: "198.51.100.10", SessionID: "local-1", ActorID: "cowrie:local-1"}); err != nil {
		t.Fatal(err)
	}

	imported := researchTestManifest("sensor-remote", "epoch-a", "ssh-cowrie", "3.1.8", researchManifestHour{
		Start: hour.Format(time.RFC3339), CowrieConnected: 2, CowrieCommands: 3, CowrieUploads: 1,
	})
	body, err := json.Marshal(imported)
	if err != nil {
		t.Fatal(err)
	}
	rec := postResearchCompare(t, s, token, body, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("compare status = %d %s", rec.Code, rec.Body.String())
	}
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	hours := researchTableByTitle(t, resp, "Aligned covered hours")
	if len(hours.Rows) != 1 || hours.Rows[0].Cells[0] != hour.Format(time.RFC3339) {
		t.Fatalf("aligned rows = %+v", hours.Rows)
	}
	cells := hours.Rows[0].Cells
	if cells[1] != "1" || cells[2] != "2" || cells[5] != "2" || cells[6] != "0" || cells[7] != "1" {
		t.Fatalf("aligned cells = %+v", cells)
	}
	overlap := researchTableByTitle(t, resp, "Coarse behavior overlap")
	foundUpload := false
	for _, row := range overlap.Rows {
		if row.Cells[0] == "upload" {
			foundUpload = true
			if row.Cells[1] != "0" || row.Cells[2] != "1" || row.Cells[3] != "0" {
				t.Fatalf("upload overlap = %+v", row.Cells)
			}
		}
	}
	if !foundUpload {
		t.Fatal("upload category missing from overlap table")
	}
	totals := researchTableByTitle(t, resp, "Comparable totals")
	if len(totals.Rows) != 1 || totals.Rows[0].Cells[0] != "1" || totals.Rows[0].Cells[2] != "1.00" ||
		totals.Rows[0].Cells[3] != "2.00" || totals.Rows[0].Cells[6] != "2" || totals.Rows[0].Cells[7] != "3" {
		t.Fatalf("totals = %+v", totals.Rows)
	}
}

func TestResearchSensorCompareOnlyIntersectingCompleteHours(t *testing.T) {
	const token = "compare-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "sensor-local", "epoch-a", "ssh-cowrie", "3.1.8")
	now := time.Now().UTC()
	first := now.Truncate(time.Hour).Add(-4 * time.Hour)
	second := first.Add(time.Hour)
	recordResearchHour(t, s.st, first, "epoch-a", "recorder-a")
	recordResearchHour(t, s.st, second, "epoch-a", "recorder-a")

	imported := researchTestManifest("sensor-remote", "epoch-a", "ssh-cowrie", "3.1.8",
		researchManifestHour{Start: second.Format(time.RFC3339), CowrieConnected: 1},
		researchManifestHour{Start: second.Add(time.Hour).Format(time.RFC3339), CowrieConnected: 9},
	)
	body, _ := json.Marshal(imported)
	rec := postResearchCompare(t, s, token, body, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("compare status = %d %s", rec.Code, rec.Body.String())
	}
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	hours := researchTableByTitle(t, resp, "Aligned covered hours")
	if len(hours.Rows) != 1 || hours.Rows[0].Cells[0] != second.Format(time.RFC3339) {
		t.Fatalf("intersection rows = %+v", hours.Rows)
	}
}

func TestResearchSensorCompareRefusesIncompatibleOrColliding(t *testing.T) {
	const token = "compare-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "sensor-local", "epoch-a", "ssh-cowrie", "3.1.8")
	hour := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	recordResearchHour(t, s.st, hour, "epoch-a", "recorder-a")
	matching := researchManifestHour{Start: hour.Format(time.RFC3339), CowrieConnected: 1}

	cases := []struct {
		name string
		body researchSensorManifest
		want int
	}{
		{name: "identity collision", body: researchTestManifest("sensor-local", "epoch-a", "ssh-cowrie", "3.1.8", matching), want: http.StatusUnprocessableEntity},
		{name: "epoch mismatch", body: researchTestManifest("sensor-remote", "epoch-b", "ssh-cowrie", "3.1.8", matching), want: http.StatusUnprocessableEntity},
		{name: "profile mismatch", body: researchTestManifest("sensor-remote", "epoch-a", "other-profile", "3.1.8", matching), want: http.StatusUnprocessableEntity},
		{name: "Cowrie version mismatch", body: researchTestManifest("sensor-remote", "epoch-a", "ssh-cowrie", "3.1.1", matching), want: http.StatusUnprocessableEntity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(tc.body)
			if rec := postResearchCompare(t, s, token, body, "application/json"); rec.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestResearchSensorCompareRejectsUnsafeRequests(t *testing.T) {
	const token = "compare-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "sensor-local", "epoch-a", "ssh-cowrie", "3.1.8")
	hour := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	recordResearchHour(t, s.st, hour, "epoch-a", "recorder-a")
	valid := researchTestManifest("sensor-remote", "epoch-a", "ssh-cowrie", "3.1.8",
		researchManifestHour{Start: hour.Format(time.RFC3339), CowrieConnected: 1})
	body, _ := json.Marshal(valid)

	if rec := postResearchCompare(t, s, "", body, "application/json"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("tokenless status = %d", rec.Code)
	}
	if rec := postResearchCompare(t, s, token, body, "text/plain"); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("content-type status = %d", rec.Code)
	}
	if rec := postResearchCompare(t, s, token, []byte(`{"schema":"shardlure.research.sensor/v1","unknown":1}`), "application/json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d", rec.Code)
	}
	for _, broken := range [][]byte{
		bytes.Replace(body, []byte(`,"cowrieTunnels":0`), nil, 1),
		bytes.Replace(body, []byte(`"cowrieTunnels":0`), []byte(`"cowrieTunnels":null`), 1),
	} {
		if rec := postResearchCompare(t, s, token, broken, "application/json"); rec.Code != http.StatusBadRequest {
			t.Fatalf("unknown count treated as zero: %d %s", rec.Code, rec.Body)
		}
	}
	trailing := append(append([]byte{}, body...), []byte(` {}`)...)
	if rec := postResearchCompare(t, s, token, trailing, "application/json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing status = %d", rec.Code)
	}
	oversize := bytes.Repeat([]byte(" "), researchCompareMaxBytes+1)
	if rec := postResearchCompare(t, s, token, oversize, "application/json"); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status = %d", rec.Code)
	}
	oversizeTrailing := append(body, oversize...)
	if rec := postResearchCompare(t, s, token, oversizeTrailing, "application/json"); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize trailing whitespace: %d %s", rec.Code, rec.Body)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/intel/research/sensor-compare", nil)
	rec := httptest.NewRecorder()
	s.handleResearchSensorCompare(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", rec.Code)
	}
}
