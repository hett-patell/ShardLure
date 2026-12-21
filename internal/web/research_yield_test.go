package web

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func archiveELFFixture() []byte {
	header := make([]byte, 256)
	copy(header, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(header[16:], 2)
	binary.LittleEndian.PutUint16(header[18:], 62)
	binary.LittleEndian.PutUint32(header[20:], 1)
	binary.LittleEndian.PutUint64(header[32:], 64)
	binary.LittleEndian.PutUint16(header[52:], 64)
	binary.LittleEndian.PutUint16(header[54:], 56)
	binary.LittleEndian.PutUint16(header[56:], 1)
	binary.LittleEndian.PutUint32(header[64:], 1) // PT_LOAD
	binary.LittleEndian.PutUint64(header[96:], 256)
	binary.LittleEndian.PutUint64(header[104:], 256)
	return header
}

func TestResearchArchiveIntegrityDeduplicatesAndDoesNotFollowSymlinks(t *testing.T) {
	s := newIntelTestServer(t, nil)
	s.evidenceDir = t.TempDir()
	dir := filepath.Join(s.evidenceDir, "cowrie")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	header := archiveELFFixture()

	hash := func(char string) string { return strings.Repeat(char, 64) }
	put := func(name string, blob []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, hash(name)), blob, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("a", header[:200])
	put("b", header)
	put("c", []byte("not an ELF"))
	put("d", header)
	if err := os.Symlink(filepath.Join(dir, hash("b")), filepath.Join(dir, hash("e"))); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	recordEvent := func(kind models.EventKind, raw string) int64 {
		t.Helper()
		e := &models.Event{TS: now, Source: models.SourceCowrie, Kind: kind, SessionID: "same-session", Raw: raw}
		if err := s.st.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	const upload = `{"eventid":"cowrie.session.file_upload","filename":"sample","url":"/tmp/sample"}`
	const download = `{"eventid":"cowrie.session.file_download","url":"http://files.invalid/sample"}`
	const redirect = `{"eventid":"cowrie.session.file_download","message":"Saved redir contents with SHA-256: abcd","destfile":"/tmp/sample"}`
	const stdin = `{"eventid":"cowrie.session.file_download","message":"Saved stdin contents with SHA-256: abcd","destfile":""}`
	const failed = `{"eventid":"cowrie.session.file_download.failed","url":"http://files.invalid/missing"}`
	up, down := recordEvent(models.KindFileUp, upload), recordEvent(models.KindFileDown, download)
	upOnly, downOnly := recordEvent(models.KindFileUp, upload), recordEvent(models.KindFileDown, download)
	for _, input := range []struct {
		key, url string
		size     int64
	}{
		{"a", fmt.Sprintf("cowrie-event:%d", up), 200},
		{"a", fmt.Sprintf("cowrie-event:%d", down), 200},
		{"b", fmt.Sprintf("cowrie-event:%d", upOnly), 256},
		{"c", fmt.Sprintf("cowrie-event:%d", downOnly), 10},
		{"d", fmt.Sprintf("cowrie-event:%d-extra", up), 200},
		{"e", "cowrie-event:999", 256},
		{"f", "cowrie-event:1000", 256},
		{"0", fmt.Sprintf("cowrie-event:%d", recordEvent(models.KindFileDown, redirect)), 256},
		{"1", fmt.Sprintf("cowrie-event:%d", recordEvent(models.KindFileDown, stdin)), 256},
		{"2", fmt.Sprintf("cowrie-event:%d", recordEvent(models.KindFileDown, redirect)), 256},
		{"2", fmt.Sprintf("cowrie-event:%d", recordEvent(models.KindFileUp, upload)), 256},
		{"3", fmt.Sprintf("cowrie-event:%d", recordEvent(models.KindFileDown, failed)), 256},
		{"4", fmt.Sprintf("cowrie-event:%d", recordEvent(models.KindFileDown, `{"eventid":`)), 256},
	} {
		if err := s.st.RecordArtifact(store.Artifact{URL: input.url, SHA256: hash(input.key), LocalPath: "/must/not/echo/this", SizeBytes: input.size, Origin: "cowrie_file_download", Status: "fetched"}); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/intel/research/archive-integrity", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "/must/not") {
		t.Fatalf("response: %d %s", rec.Code, rec.Body)
	}
	data := decodeResearch(t, rec)
	audit := findResearchTable(t, data, "Archive sample")
	if len(audit.Rows) != 11 {
		t.Fatalf("archive sample counted duplicate or skipped records: %+v", audit.Rows)
	}
	got := map[string][2]string{}
	for _, row := range audit.Rows {
		got[row.Cells[0][:1]] = [2]string{row.Cells[3], row.Cells[4]}
	}
	want := map[string][2]string{
		"a": {"Truncated ELF", "Both"},
		"b": {"ELF: no truncation detected", "Upload only"},
		"c": {"Not ELF", "Download only"},
		"d": {"Archived size differs", "Unknown"},
		"e": {"File unavailable", "Unknown"},
		"f": {"File unavailable", "Unknown"},
		"0": {"File unavailable", "Redirect"},
		"1": {"File unavailable", "Stdin"},
		"2": {"File unavailable", "Mixed"},
		"3": {"File unavailable", "Unknown"},
		"4": {"File unavailable", "Unknown"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("archive classifications and links = %v, want %v", got, want)
	}
	summary := findResearchTable(t, data, "File completeness in this sample")
	for _, row := range summary.Rows {
		if row.Cells[0] == "File unavailable" {
			counts := map[string]string{}
			for i, col := range summary.Columns[1:] {
				counts[col] = row.Cells[i+1]
			}
			want := map[string]string{"Distinct hashes": "7", "Upload only": "0", "Download only": "0", "Both": "0", "Redirect": "1", "Stdin": "1", "Mixed": "1", "Unknown": "4"}
			if !reflect.DeepEqual(counts, want) {
				t.Fatalf("archive summary = %v, want %v", counts, want)
			}
			return
		}
	}
	t.Fatal("missing File unavailable row")
}

func TestResearchSensorVariantsCompareVettedYieldOnlyForMeasuredOverlap(t *testing.T) {
	const token = "variant-comparison-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})
	setResearchTags(t, "local-control", "paired-test", "control", "3.1.8")
	hour := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	earlier, later := hour.Add(-time.Hour), hour.Add(time.Hour)
	for _, start := range []time.Time{earlier, hour} {
		recordResearchHour(t, s.st, start, "paired-test", "collector")
		researchCoveredEvent(t, s.st, start.Add(time.Minute), start.Format(time.RFC3339))
	}
	if err := s.st.RecordBazaarUpload(store.BazaarUpload{SHA256: strings.Repeat("a", 64), ResponseStatus: "inserted", UploadedAt: hour.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.st.RecordBazaarUpload(store.BazaarUpload{SHA256: strings.Repeat("b", 64), ResponseStatus: "file_already_known", UploadedAt: hour.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.st.RecordURLhausSubmission("https://known.invalid/listed", store.URLhausStatusAlreadyListed, hour.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.st.RecordThreatFoxSubmission("https://confirmed.invalid/ioc", "url", "elf.mirai", "submitted", hour.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	remote := researchTestManifest("variant", "paired-test", "login-policy", "3.1.8",
		researchManifestHour{Start: earlier.Format(time.RFC3339), CowrieConnected: 99}, // legacy hour has no yield data
		researchManifestHour{Start: hour.Format(time.RFC3339), CowrieConnected: 2, Yield: &researchManifestYield{URLhaus: 1}},
		researchManifestHour{Start: later.Format(time.RFC3339), CowrieConnected: 1, Yield: &researchManifestYield{Bazaar: 99}},
	)
	remote.Version = store.ResearchDeploymentMeta().Version
	post := func(mode string, data []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/intel/research/sensor-compare?window=24"+mode, bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.handleResearchSensorCompare(w, r)
		return w
	}
	body, _ := json.Marshal(remote)
	if res := post("", body); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mixing profiles without opt-in returned %d: %s", res.Code, res.Body)
	}
	if res := post("&mode=variants", bytes.Replace(body, []byte(`"newArchiveHashes":0`), []byte(`"privateURL":"https://secret.invalid/"`), 1)); res.Code != http.StatusBadRequest {
		t.Fatalf("unknown nested yield accepted: %d", res.Code)
	}
	res := post("&mode=variants", body)
	if res.Code != http.StatusOK {
		t.Fatalf("variant comparison status %d: %s", res.Code, res.Body)
	}
	data := decodeResearch(t, res)
	if !strings.Contains(data.Note, "1 covered hour(s) with yield on both sensors") {
		t.Fatalf("legacy or uncovered hours affected yield scope: %s", data.Note)
	}
	rows := findResearchTable(t, data, "Evidence yield").Rows
	var want = [][]string{
		{"First retained Cowrie archive hashes", "0", "0", "0.00", "0.00"},
		{"New MalwareBazaar samples", "1", "0", "1000.00", "0.00"},
		{"New URLhaus URLs", "0", "1", "0.00", "500.00"},
		{"New ThreatFox IOCs", "1", "0", "1000.00", "0.00"},
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d rows, want %d", len(rows), len(want))
	}
	for i, row := range rows {
		if !reflect.DeepEqual(row.Cells, want[i]) {
			t.Errorf("row %d = %q, want %q", i, row.Cells, want[i])
		}
	}
	for _, forbidden := range []string{".invalid", strings.Repeat("a", 64)} {
		if strings.Contains(res.Body.String(), forbidden) {
			t.Fatalf("aggregate comparison leaked %q", forbidden)
		}
	}
}
