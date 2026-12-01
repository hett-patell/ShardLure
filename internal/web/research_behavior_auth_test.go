package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/netmatch"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func researchAuthBucket(source, ip, category string, at time.Time, events int) store.ResearchAuthBucket {
	return store.ResearchAuthBucket{Source: source, Hour: at, SrcIP: ip, Category: category, Events: events, BadPass: events}
}

func TestResearchAuthWavesAdminExcludedAndGenericCommon(t *testing.T) {
	base := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	priorSince := base
	currentSince := base.Add(4 * time.Hour)
	var buckets []store.ResearchAuthBucket
	for i := range 4 {
		buckets = append(buckets, researchAuthBucket("journal", "192.0.2."+string(rune('1'+i)), "privileged", base.Add(30*time.Minute), 1))
		buckets = append(buckets, researchAuthBucket("journal", "198.51.100."+string(rune('1'+i)), "privileged", currentSince.Add(30*time.Minute), 1))
	}
	for i := range 3 {
		buckets = append(buckets, researchAuthBucket("journal", "203.0.113."+string(rune('1'+i)), "database", currentSince.Add(90*time.Minute), 1))
	}
	buckets = append(buckets, researchAuthBucket("journal", "192.0.2.99", "privileged", currentSince.Add(40*time.Minute), 9))
	waves, summaries := researchAuthWaves(buckets, currentSince, priorSince, func(ip string) bool { return ip == "192.0.2.99" }, 5)
	if len(summaries) != 1 || summaries[0].CurrentSources != 7 || summaries[0].PriorSources != 4 {
		t.Fatalf("summary = %+v", summaries)
	}
	if len(waves) != 1 {
		t.Fatalf("waves = %+v", waves)
	}
	w := waves[0]
	if w.CurrentSources != 7 || w.PriorSources != 4 || w.CurrentEvents != 7 {
		t.Fatalf("wave counts = %+v", w)
	}
	if len(w.Uncommon) != 1 || w.Uncommon[0].Name != "database" || w.Uncommon[0].Sources != 3 {
		t.Fatalf("uncommon = %+v", w.Uncommon)
	}
	if w.Confidence != "moderate" || !strings.Contains(w.Basis, "database") {
		t.Fatalf("wave confidence/basis = %+v", w)
	}

	// Remove the uncommon category: a large but generic (privileged) wave is
	// common-only and must stay low confidence.
	var commonOnly []store.ResearchAuthBucket
	for i := range 4 {
		commonOnly = append(commonOnly, researchAuthBucket("journal", "192.0.2."+string(rune('1'+i)), "generic", base.Add(30*time.Minute), 1))
		commonOnly = append(commonOnly, researchAuthBucket("journal", "198.51.100."+string(rune('1'+i)), "generic", currentSince.Add(30*time.Minute), 1))
	}
	waves, _ = researchAuthWaves(commonOnly, currentSince, priorSince, nil, 5)
	if len(waves) != 1 || waves[0].Confidence != "low" || !strings.Contains(waves[0].Basis, "common target categories only") {
		t.Fatalf("common-only wave = %+v", waves)
	}
}

func TestResearchAuthWavesChronologicalClusters(t *testing.T) {
	base := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	priorSince := base
	currentSince := base.Add(4 * time.Hour)
	buckets := []store.ResearchAuthBucket{
		researchAuthBucket("journal", "192.0.2.1", "privileged", currentSince.Add(30*time.Minute), 1),
		researchAuthBucket("journal", "192.0.2.2", "privileged", currentSince.Add(3*time.Hour+30*time.Minute), 1),
	}
	waves, _ := researchAuthWaves(buckets, currentSince, priorSince, nil, 5)
	if len(waves) != 2 {
		t.Fatalf("waves = %+v", waves)
	}
	if !waves[0].Start.Equal(currentSince.Add(30*time.Minute)) || !waves[1].Start.Equal(currentSince.Add(3*time.Hour+30*time.Minute)) {
		t.Fatalf("chronology = %s then %s", waves[0].Start, waves[1].Start)
	}
	// No prior control sources means category rarity is unknown, not rare.
	if waves[0].Confidence != "low" || !strings.Contains(waves[0].Basis, "fewer than 4 sources") {
		t.Fatalf("sparse control wave = %+v", waves[0])
	}
}

func TestResearchAuthHandlerExcludesAdminAndCredentials(t *testing.T) {
	s, st := hasshTestServer(t)
	s.abuseAdmin = netmatch.New([]string{"192.0.2.99"})
	mux := http.NewServeMux()
	mux.HandleFunc("/api/intel/research/auth", s.handleResearchAuth)
	nowHour := time.Now().UTC().Truncate(time.Hour)
	prior := nowHour.Add(-13 * time.Hour)
	current := nowHour.Add(-1 * time.Hour)
	add := func(session string, source models.Source, ip, user string, at time.Time) {
		t.Helper()
		if err := st.InsertEvent(&models.Event{TS: at, Source: source, Kind: models.KindFailedPass,
			SrcIP: ip, Username: user, SessionID: session, Password: "hunter2", ActorID: string(source) + ":" + ip}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 4 {
		add("p"+string(rune('0'+i)), models.SourceJournal, "192.0.2."+string(rune('1'+i)), "root", prior.Add(10*time.Minute))
		add("c"+string(rune('0'+i)), models.SourceJournal, "198.51.100."+string(rune('1'+i)), "root", current.Add(10*time.Minute))
	}
	for i := range 3 {
		add("db"+string(rune('0'+i)), models.SourceJournal, "203.0.113."+string(rune('1'+i)), "oracle", current.Add(20*time.Minute))
	}
	add("admin", models.SourceJournal, "192.0.2.99", "root", current.Add(30*time.Minute))
	add("decoy", models.SourceCowrie, "198.18.0.1", "admin", current.Add(40*time.Minute))
	add("future", models.SourceJournal, "198.51.100.200", "futureuser", nowHour.Add(time.Hour))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/intel/research/auth?window=24", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, leak := range []string{"hunter2", "root", "oracle", "futureuser", "192.0.2.99", "198.51.100.1", "203.0.113.1", "198.18.0.1", "198.51.100.200"} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	var resp researchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	summary := researchFindTable(t, resp, "Failed-auth comparison")
	var journalSources, cowrieSources int
	for _, row := range summary.Rows {
		switch row.Cells[0] {
		case "journal":
			journalSources = researchAtoi(t, row.Cells[7])
		case "cowrie":
			cowrieSources = researchAtoi(t, row.Cells[7])
		}
	}
	if journalSources != 7 || cowrieSources != 1 {
		t.Fatalf("summary sources journal/cowrie = %d/%d, want 7/1", journalSources, cowrieSources)
	}
	journal := researchFindTable(t, resp, "Journal failed-auth waves")
	if len(journal.Rows) != 1 {
		t.Fatalf("journal waves = %+v", journal.Rows)
	}
	if researchAtoi(t, journal.Rows[0].Cells[4]) != 7 || !strings.Contains(journal.Rows[0].Cells[9], "database") || journal.Rows[0].Cells[13] != "moderate" {
		t.Fatalf("journal wave = %+v", journal.Rows[0])
	}
	decoy := researchFindTable(t, resp, "Cowrie decoy failed-auth waves")
	if len(decoy.Rows) != 1 || researchAtoi(t, decoy.Rows[0].Cells[4]) != 1 {
		t.Fatalf("cowrie wave = %+v", decoy.Rows)
	}
}

func researchAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("not a count: %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}
