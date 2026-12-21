package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/intel/vt"
	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
)

const verdictResearchSHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func putVerdictResearchEvidence(t *testing.T, s *Server, v vt.Verdict) {
	t.Helper()
	v.CacheVersion = 1
	v.SHA256 = verdictResearchSHA
	if v.Permalink == "" {
		v.Permalink = "https://www.virustotal.com/gui/file/" + verdictResearchSHA
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.st.PutPayloadIntel(verdictResearchSHA, vt.Source, string(raw)); err != nil {
		t.Fatalf("seed verdict: %v", err)
	}
}

func verdictResearchRequest(method, target, body, token string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-ShardLure-Token", token)
	}
	return req
}

func findVerdictResearchTable(resp researchResponse, title string) (researchTable, bool) {
	for _, table := range resp.Tables {
		if table.Title == title {
			return table, true
		}
	}
	return researchTable{}, false
}

func TestResearchVerdictsCacheOnlyTracksNotFoundDetectionAndDisagreement(t *testing.T) {
	var providerCalls atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		http.Error(w, "must not be called", http.StatusInternalServerError)
	}))
	defer upstream.Close()

	s := newIntelTestServer(t, map[string]string{settings.KeyVT: "k"})
	s.vtEndpoint = upstream.URL

	get := func() researchResponse {
		w := httptest.NewRecorder()
		s.handleResearchVerdicts(w, verdictResearchRequest(http.MethodGet,
			"/api/intel/research/verdicts?sha="+verdictResearchSHA, "", ""))
		if w.Code != http.StatusOK {
			t.Fatalf("code = %d: %s", w.Code, w.Body.String())
		}
		var out researchResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out
	}

	// Empty cache: a meaningful note, no tables, and no provider call.
	empty := get()
	if empty.Note == "" || !strings.Contains(strings.ToLower(empty.Note), "no cached provider report") {
		t.Errorf("empty note = %q", empty.Note)
	}
	if len(empty.Tables) != 0 {
		t.Errorf("empty tables = %+v", empty.Tables)
	}
	if calls := providerCalls.Load(); calls != 0 {
		t.Fatalf("render made %d provider call(s)", calls)
	}

	notFoundAt := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	putVerdictResearchEvidence(t, s, vt.Verdict{
		Found: false, Verdict: "unknown", Permalink: "https://www.virustotal.com/gui/file/" + verdictResearchSHA,
		FetchedAt: notFoundAt,
	})
	notFound := get()
	if !strings.Contains(notFound.Note, "not found") || !strings.Contains(notFound.Note, "undetected") {
		t.Errorf("not-found note = %q", notFound.Note)
	}
	report, ok := findVerdictResearchTable(notFound, "Cached provider report ("+vt.Source+")")
	if !ok || len(report.Rows) != 1 {
		t.Fatalf("not-found report table = %+v", report)
	}
	if report.Rows[0].Cells[0] != "not found" {
		t.Errorf("report state = %q", report.Rows[0].Cells[0])
	}
	if report.Rows[0].Cells[1] != "not reported" {
		t.Errorf("not-found analysis = %q", report.Rows[0].Cells[1])
	}
	if report.Rows[0].Cells[2] != notFoundAt.Format(time.RFC3339) {
		t.Errorf("not-found retrieval = %q", report.Rows[0].Cells[2])
	}
	history, ok := findVerdictResearchTable(notFound, "Changed provider observations")
	if !ok || len(history.Rows) != 1 {
		t.Fatalf("not-found history = %+v", history)
	}
	if history.Rows[0].Cells[2] != "not found" {
		t.Errorf("history state = %q", history.Rows[0].Cells[2])
	}

	analysisAt := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	putVerdictResearchEvidence(t, s, vt.Verdict{
		Found: true, Verdict: "malicious", Malicious: 38, Suspicious: 1, Harmless: 0,
		Undetected: 22, TotalEngine: 61, ThreatLabel: "trojan.mirai/gafgyt",
		LastAnalysis: &analysisAt, FetchedAt: notFoundAt.Add(time.Hour),
	})
	detected := get()
	if !strings.Contains(detected.Note, "Provider analysis time") || !strings.Contains(detected.Note, "retrieved") {
		t.Errorf("detected note = %q", detected.Note)
	}
	report, _ = findVerdictResearchTable(detected, "Cached provider report ("+vt.Source+")")
	if report.Rows[0].Cells[0] != "found" {
		t.Errorf("detected state = %q", report.Rows[0].Cells[0])
	}
	if report.Rows[0].Cells[1] != analysisAt.Format(time.RFC3339) {
		t.Errorf("detected analysis = %q", report.Rows[0].Cells[1])
	}
	if report.Rows[0].Cells[4] != "38" || report.Rows[0].Cells[7] != "22" || report.Rows[0].Cells[8] != "61" {
		// Cells: 0 state, 1 analysis, 2 retrieved, 3 verdict,
		// 4 malicious, 5 suspicious, 6 harmless, 7 undetected,
		// 8 total, 9 label, 10 reference.
		t.Errorf("detected counts = %v", report.Rows[0].Cells)
	}
	history, _ = findVerdictResearchTable(detected, "Changed provider observations")
	if len(history.Rows) != 2 {
		t.Fatalf("detected history rows = %d, want not-found + detected", len(history.Rows))
	}
	if history.Rows[0].Cells[9] != "trojan.mirai/gafgyt" {
		t.Errorf("newest label = %q", history.Rows[0].Cells[9])
	}

	// Same counts, different provider family suggestion: a distinct claim.
	putVerdictResearchEvidence(t, s, vt.Verdict{
		Found: true, Verdict: "malicious", Malicious: 38, Suspicious: 1, Harmless: 0,
		Undetected: 22, TotalEngine: 61, ThreatLabel: "trojan.gafgyt",
		LastAnalysis: &analysisAt, FetchedAt: notFoundAt.Add(2 * time.Hour),
	})
	disagreed := get()
	report, _ = findVerdictResearchTable(disagreed, "Cached provider report ("+vt.Source+")")
	if report.Rows[0].Cells[9] != "trojan.gafgyt" {
		t.Errorf("latest label = %q", report.Rows[0].Cells[9])
	}
	history, _ = findVerdictResearchTable(disagreed, "Changed provider observations")
	if len(history.Rows) != 3 {
		t.Fatalf("disagreement history rows = %d, want 3", len(history.Rows))
	}
	labels := map[string]bool{}
	for _, row := range history.Rows {
		labels[row.Cells[9]] = true
	}
	if !labels["trojan.mirai/gafgyt"] || !labels["trojan.gafgyt"] {
		t.Errorf("history lost a distinct provider label: %v", labels)
	}
	if calls := providerCalls.Load(); calls != 0 {
		t.Errorf("cached research view made %d provider call(s)", calls)
	}
}

func TestResearchVerdictsHistoryOnlyFromSuccessfulLookup(t *testing.T) {
	shaFailed := "a" + strings.Repeat("0", 63)
	var okCalls atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, shaFailed) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		okCalls.Add(1)
		_, _ = w.Write([]byte(`{"data":{"attributes":{
			"last_analysis_stats":{"malicious":7,"suspicious":0,"harmless":1,"undetected":20},
			"last_analysis_date":1750000000,
			"popular_threat_classification":{"suggested_threat_label":"trojan.mirai"}}}}`))
	}))
	defer upstream.Close()

	s := newIntelTestServer(t, map[string]string{settings.KeyVT: "k"})
	s.vtEndpoint = upstream.URL

	callVT := func(sha string) vtVerdictResponse {
		w := httptest.NewRecorder()
		s.handleIntelPayloadVT(w, verdictResearchRequest(http.MethodGet,
			"/api/intel/payload/vt?sha="+sha, "", ""))
		if w.Code != http.StatusOK {
			t.Fatalf("vt code = %d: %s", w.Code, w.Body.String())
		}
		var out vtVerdictResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode vt: %v", err)
		}
		return out
	}
	research := func(sha string) researchResponse {
		w := httptest.NewRecorder()
		s.handleResearchVerdicts(w, verdictResearchRequest(http.MethodGet,
			"/api/intel/research/verdicts?sha="+sha, "", ""))
		if w.Code != http.StatusOK {
			t.Fatalf("research code = %d: %s", w.Code, w.Body.String())
		}
		var out researchResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode research: %v", err)
		}
		return out
	}

	// A provider error is reported in-band and must not seed cache or history.
	failed := callVT(shaFailed)
	if failed.Error == "" || failed.Verdict != nil {
		t.Fatalf("rate limit should be in-band and verdict-free: %+v", failed)
	}
	if hist, err := s.st.PayloadIntelHistory(shaFailed, vt.Source, 0); err != nil || len(hist) != 0 {
		t.Fatalf("failed lookup recorded history: %+v %v", hist, err)
	}
	if _, found, _ := s.st.GetPayloadIntel(shaFailed, vt.Source); found {
		t.Fatal("failed lookup was cached")
	}
	if resp := research(shaFailed); len(resp.Tables) != 0 {
		t.Fatalf("failed lookup produced research tables: %+v", resp.Tables)
	}

	// Cancellation surfaces as an error and, like any provider failure, must
	// not seed the cache or the evidence history.
	cancelledSHA := strings.Repeat("c", 64)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := verdictResearchRequest(http.MethodGet,
		"/api/intel/payload/vt?sha="+cancelledSHA, "", "")
	req = req.WithContext(ctx)
	w := httptest.NewRecorder()
	s.handleIntelPayloadVT(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("canceled lookup code = %d: %s", w.Code, w.Body.String())
	}
	var cancelled vtVerdictResponse
	if err := json.Unmarshal(w.Body.Bytes(), &cancelled); err != nil {
		t.Fatalf("decode canceled: %v", err)
	}
	if cancelled.Error == "" || cancelled.Verdict != nil {
		t.Fatalf("canceled lookup = %+v, want in-band error and no verdict", cancelled)
	}
	if hist, err := s.st.PayloadIntelHistory(cancelledSHA, vt.Source, 0); err != nil || len(hist) != 0 {
		t.Fatalf("canceled lookup recorded history: %+v %v", hist, err)
	}
	if _, found, _ := s.st.GetPayloadIntel(cancelledSHA, vt.Source); found {
		t.Fatal("canceled lookup was cached")
	}

	// A successful operator-triggered lookup records exactly one claim.
	okSHA := strings.Repeat("b", 64)
	if out := callVT(okSHA); out.Verdict == nil {
		t.Fatalf("successful lookup error = %q", out.Error)
	}
	hist, err := s.st.PayloadIntelHistory(okSHA, vt.Source, 0)
	if err != nil || len(hist) != 1 {
		t.Fatalf("successful lookup history = %+v %v", hist, err)
	}
	if !hist[0].Found || hist[0].ThreatLabel != "trojan.mirai" || hist[0].AnalysisAt == nil {
		t.Errorf("recorded claim = %+v", hist[0])
	}
	if resp := research(okSHA); len(resp.Tables) != 2 {
		t.Fatalf("successful lookup research tables = %+v", resp.Tables)
	}

	// The second lookup is a cache hit: no provider call, no extra history.
	before := okCalls.Load()
	if out := callVT(okSHA); out.Verdict == nil || !out.Verdict.Cached {
		t.Fatalf("cache hit verdict = %+v", out.Verdict)
	}
	if after := okCalls.Load(); after != before {
		t.Errorf("cache hit called the provider: %d -> %d", before, after)
	}
	if hist, _ := s.st.PayloadIntelHistory(okSHA, vt.Source, 0); len(hist) != 1 {
		t.Errorf("cache hit changed history: %+v", hist)
	}
}

func TestResearchVerdictsHidesOperatorClaimsWithoutToken(t *testing.T) {
	s := newIntelTestServer(t, nil)
	if _, err := s.st.PutPayloadIntelClaim(verdictResearchSHA, store.PayloadClaimFamilyAlias, "mirai", "analyst"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.st.PutPayloadIntelClaim(verdictResearchSHA, store.PayloadClaimReportReference, "https://example.test/report", "analyst"); err != nil {
		t.Fatal(err)
	}

	get := func() researchResponse {
		w := httptest.NewRecorder()
		s.handleResearchVerdicts(w, verdictResearchRequest(http.MethodGet,
			"/api/intel/research/verdicts?sha="+verdictResearchSHA, "", ""))
		if w.Code != http.StatusOK {
			t.Fatalf("code = %d: %s", w.Code, w.Body.String())
		}
		var out researchResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out
	}

	// Tokenless open mode: provider evidence is allowed, operator entries are
	// neither read nor disclosed.
	tokenless := get()
	if _, ok := findVerdictResearchTable(tokenless, "Operator-confirmed exact-hash family aliases"); ok {
		t.Error("tokenless GET exposed confirmed aliases")
	}
	if _, ok := findVerdictResearchTable(tokenless, "Operator-entered exact-hash report references"); ok {
		t.Error("tokenless GET exposed report references")
	}
	if strings.Contains(tokenless.Note, "operator-confirmed") || strings.Contains(tokenless.Note, "operator-entered") {
		t.Errorf("tokenless note discusses operator claims: %q", tokenless.Note)
	}

	// A configured token (and a request proving it) includes the claims.
	if err := s.keys.Set(settings.KeyDashToken, "tok"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleResearchVerdicts(w, verdictResearchRequest(http.MethodGet,
		"/api/intel/research/verdicts?sha="+verdictResearchSHA, "", "tok"))
	if w.Code != http.StatusOK {
		t.Fatalf("token GET code = %d: %s", w.Code, w.Body.String())
	}
	var tokened researchResponse
	if err := json.Unmarshal(w.Body.Bytes(), &tokened); err != nil {
		t.Fatal(err)
	}
	if aliases, ok := findVerdictResearchTable(tokened, "Operator-confirmed exact-hash family aliases"); !ok || len(aliases.Rows) != 1 {
		t.Errorf("token GET aliases = %+v", aliases)
	}
	if refs, ok := findVerdictResearchTable(tokened, "Operator-entered exact-hash report references"); !ok || len(refs.Rows) != 1 {
		t.Errorf("token GET references = %+v", refs)
	}
}

func TestResearchVerdictsRejectsBadSHA(t *testing.T) {
	s := newIntelTestServer(t, nil)
	for _, target := range []string{
		"/api/intel/research/verdicts",
		"/api/intel/research/verdicts?sha=abc",
		"/api/intel/research/verdicts?sha=" + strings.Repeat("z", 64),
	} {
		w := httptest.NewRecorder()
		s.handleResearchVerdicts(w, verdictResearchRequest(http.MethodGet, target, "", ""))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: code = %d, want 400", target, w.Code)
		}
	}
}

func TestResearchVerdictNoteRequiresConfiguredToken(t *testing.T) {
	s := newIntelTestServer(t, nil)
	w := httptest.NewRecorder()
	s.handleResearchVerdictNote(w, verdictResearchRequest(http.MethodPost,
		"/api/intel/research/verdict-note",
		`{"sha":"`+verdictResearchSHA+`","kind":"alias","value":"mirai"}`, ""))
	if w.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403 when no dashboard token is configured", w.Code)
	}
}

func TestResearchVerdictNoteWritesDistinctClaimsWithoutFetching(t *testing.T) {
	var providerCalls atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		http.Error(w, "must not be fetched", http.StatusInternalServerError)
	}))
	defer upstream.Close()

	const token = "research-token"
	s := newIntelTestServer(t, map[string]string{settings.KeyDashToken: token})

	post := func(body, token string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleResearchVerdictNote(w, verdictResearchRequest(http.MethodPost,
			"/api/intel/research/verdict-note", body, token))
		return w
	}

	if w := post(`{"sha":"`+verdictResearchSHA+`","kind":"alias","value":"mirai"}`, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated code = %d, want 401", w.Code)
	}
	if w := post(`{"sha":"`+verdictResearchSHA+`","kind":"alias","value":"mirai"}`, token); w.Code != http.StatusOK {
		t.Fatalf("alias code = %d: %s", w.Code, w.Body.String())
	}
	// Duplicate explicit entry is idempotent, not a second distinct alias.
	if w := post(`{"sha":"`+verdictResearchSHA+`","kind":"alias","value":"mirai"}`, token); w.Code != http.StatusOK {
		t.Fatalf("duplicate alias code = %d: %s", w.Code, w.Body.String())
	}
	if w := post(`{"sha":"`+verdictResearchSHA+`","kind":"report","value":"`+upstream.URL+`/report/exact-hash","source":"analyst"}`, token); w.Code != http.StatusOK {
		t.Fatalf("report code = %d: %s", w.Code, w.Body.String())
	}

	get := func() researchResponse {
		w := httptest.NewRecorder()
		s.handleResearchVerdicts(w, verdictResearchRequest(http.MethodGet,
			"/api/intel/research/verdicts?sha="+verdictResearchSHA, "", token))
		if w.Code != http.StatusOK {
			t.Fatalf("GET code = %d: %s", w.Code, w.Body.String())
		}
		var out researchResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out
	}
	resp := get()
	aliases, ok := findVerdictResearchTable(resp, "Operator-confirmed exact-hash family aliases")
	if !ok || len(aliases.Rows) != 1 {
		t.Fatalf("alias table = %+v", aliases)
	}
	if aliases.Rows[0].Cells[0] != "mirai" || aliases.Rows[0].Cells[1] != "operator" {
		t.Errorf("alias row = %v, want default operator source", aliases.Rows[0].Cells)
	}
	references, ok := findVerdictResearchTable(resp, "Operator-entered exact-hash report references")
	if !ok || len(references.Rows) != 1 {
		t.Fatalf("reference table = %+v", references)
	}
	if references.Rows[0].Cells[0] != upstream.URL+"/report/exact-hash" || references.Rows[0].Cells[1] != "analyst" {
		t.Errorf("reference row = %v", references.Rows[0].Cells)
	}
	if !strings.Contains(resp.Note, "operator-entered") || !strings.Contains(resp.Note, "does not verify the remote report") {
		t.Errorf("note does not state operator-entered provenance: %q", resp.Note)
	}
	if calls := providerCalls.Load(); calls != 0 {
		t.Errorf("submitted URL was fetched %d time(s)", calls)
	}

	// Invalid entries are refused without reflecting their text.
	bad := []string{
		`{"sha":"` + verdictResearchSHA + `","kind":"family","value":"mirai"}`,
		`{"sha":"abc","kind":"alias","value":"mirai"}`,
		`{"sha":"` + verdictResearchSHA + `","kind":"alias","value":""}`,
		`{"sha":"` + verdictResearchSHA + `","kind":"report","value":"ftp://example.test/x"}`,
		`{"sha":"` + verdictResearchSHA + `","kind":"report","value":"https://user:pass@example.test/x"}`,
	}
	for _, body := range bad {
		if w := post(body, token); w.Code != http.StatusBadRequest {
			t.Errorf("body %s: code = %d, want 400", body, w.Code)
		}
	}

	// Wrong verb is refused before token checking.
	w := httptest.NewRecorder()
	s.handleResearchVerdictNote(w, verdictResearchRequest(http.MethodGet,
		"/api/intel/research/verdict-note", "", token))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET code = %d, want 405", w.Code)
	}
}
