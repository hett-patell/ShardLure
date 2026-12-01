package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func payloadIntelTestPayload(t *testing.T, found bool, verdict string, malicious, undetected int, label string, analysis *time.Time, fetched time.Time) string {
	t.Helper()
	body := map[string]any{
		"cacheVersion": 1,
		"found":        found,
		"verdict":      verdict,
		"malicious":    malicious,
		"undetected":   undetected,
		"totalEngines": malicious + undetected,
		"fetchedAt":    fetched.UTC().Format(time.RFC3339Nano),
	}
	if label != "" {
		body["threatLabel"] = label
	}
	if analysis != nil {
		body["lastAnalysis"] = analysis.UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestResearchPayloadIntelHistoryKeepsDistinctClaimsAndBounds(t *testing.T) {
	s := newTestStore(t, "payload-history.db")
	sha := strings.Repeat("a", 64)
	analysis := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	retrieved := time.Date(2026, 12, 1, 1, 2, 3, 0, time.UTC)

	// A not-found answer is a claim, but has no provider analysis timestamp.
	if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, false, "unknown", 0, 0, "", nil, retrieved)); err != nil {
		t.Fatalf("put not found: %v", err)
	}
	history, err := s.PayloadIntelHistory(sha, "virustotal", 0)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if len(history) != 1 || history[0].Found || history[0].AnalysisAt != nil {
		t.Fatalf("not-found history = %+v", history)
	}
	if !history[0].RetrievedAt.Equal(retrieved) {
		t.Errorf("retrieved = %v, want %v", history[0].RetrievedAt, retrieved)
	}

	// A re-fetch whose semantic claim is unchanged must not append a row,
	// even though the retrieval time and presentation fields moved.
	if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, false, "unknown", 0, 0, "", nil, retrieved.Add(time.Hour))); err != nil {
		t.Fatalf("put duplicate not found: %v", err)
	}
	if history, _ = s.PayloadIntelHistory(sha, "virustotal", 0); len(history) != 1 {
		t.Fatalf("duplicate not-found appended history: %+v", history)
	}

	// Detection is a new claim with its own reported analysis time.
	if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, true, "malicious", 38, 22, "trojan.mirai/gafgyt", &analysis, retrieved.Add(2*time.Hour))); err != nil {
		t.Fatalf("put detected: %v", err)
	}
	if history, _ = s.PayloadIntelHistory(sha, "virustotal", 0); len(history) != 2 {
		t.Fatalf("detected history = %d rows", len(history))
	}
	latest := history[0]
	if !latest.Found || latest.AnalysisAt == nil || !latest.AnalysisAt.Equal(analysis) {
		t.Fatalf("latest observation = %+v", latest)
	}
	if !latest.RetrievedAt.Equal(retrieved.Add(2 * time.Hour)) {
		t.Errorf("latest retrieved = %v", latest.RetrievedAt)
	}
	if latest.Malicious != 38 || latest.Undetected != 22 || latest.TotalEngines != 60 {
		t.Errorf("latest counts = %+v", latest)
	}
	if latest.ThreatLabel != "trojan.mirai/gafgyt" {
		t.Errorf("latest label = %q", latest.ThreatLabel)
	}

	// A changed provider family suggestion is a distinct claim even with the
	// same engine counts and analysis time.
	if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, true, "malicious", 38, 22, "trojan.gafgyt", &analysis, retrieved.Add(3*time.Hour))); err != nil {
		t.Fatalf("put disagreed label: %v", err)
	}
	if history, _ = s.PayloadIntelHistory(sha, "virustotal", 0); len(history) != 3 {
		t.Fatalf("changed label history = %d rows, want 3", len(history))
	}

	// Bounded per (hash, provider).
	for i := range payloadIntelHistoryCap + 5 {
		label := "variant-" + strings.Repeat("x", i+1)
		if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, true, "malicious", i+1, 1, label, &analysis, retrieved.Add(time.Duration(i+4)*time.Hour))); err != nil {
			t.Fatalf("put variant %d: %v", i, err)
		}
	}
	if history, _ = s.PayloadIntelHistory(sha, "virustotal", 0); len(history) != payloadIntelHistoryCap {
		t.Fatalf("history = %d rows, cap = %d", len(history), payloadIntelHistoryCap)
	}
	if history[0].ThreatLabel != "variant-"+strings.Repeat("x", payloadIntelHistoryCap+5) {
		t.Errorf("newest row kept = %q", history[0].ThreatLabel)
	}

	// Reads are clamped to the same bound.
	if history, _ = s.PayloadIntelHistory(sha, "virustotal", payloadIntelHistoryCap*10); len(history) != payloadIntelHistoryCap {
		t.Errorf("oversized limit returned %d rows", len(history))
	}
}

func TestResearchPayloadIntelHistorySeparatesNotFoundFromUndetected(t *testing.T) {
	s := newTestStore(t, "payload-notfound-undetected.db")
	sha := strings.Repeat("b", 64)
	now := time.Date(2026, 12, 1, 4, 0, 0, 0, time.UTC)

	if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, false, "unknown", 0, 0, "", nil, now)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, true, "benign", 0, 60, "", nil, now.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	history, err := s.PayloadIntelHistory(sha, "virustotal", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("history = %d rows, want not-found and undetected distinct", len(history))
	}
	if !history[0].Found || history[0].Undetected != 60 {
		t.Errorf("undetected claim = %+v", history[0])
	}
	if history[1].Found || history[1].Undetected != 0 {
		t.Errorf("not-found claim = %+v", history[1])
	}
}

func TestResearchPayloadIntelHistorySkipsNonVerdictPayloads(t *testing.T) {
	s := newTestStore(t, "payload-history-skip.db")
	sha := strings.Repeat("c", 64)
	for _, payload := range []string{`{"cacheVersion":1}`, `{}`, `not json`} {
		if err := s.PutPayloadIntel(sha, "virustotal", payload); err != nil {
			t.Fatalf("put %q: %v", payload, err)
		}
	}
	history, err := s.PayloadIntelHistory(sha, "virustotal", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 0 {
		t.Fatalf("non-verdict payloads recorded history: %+v", history)
	}
	if rec, found, err := s.GetPayloadIntel(sha, "virustotal"); err != nil || !found || rec.Payload != "not json" {
		t.Fatalf("cache row should still be written: %+v %v %v", rec, found, err)
	}
}

func TestResearchPayloadIntelEvidenceOnExistingCacheTable(t *testing.T) {
	s := newTestStore(t, "payload-existing.db")
	sha := strings.Repeat("9", 64)
	// An existing database may already have the single cache table from an
	// older build. The lazy DDL must add the evidence tables without touching
	// the legacy row, and must not invent history for a lookup that predates
	// this feature.
	if _, err := s.db.Exec(`
CREATE TABLE payload_intel (
  sha256 TEXT NOT NULL, source TEXT NOT NULL, payload TEXT NOT NULL,
  fetched_at TEXT NOT NULL, PRIMARY KEY (sha256, source)
);
INSERT INTO payload_intel(sha256,source,payload,fetched_at)
VALUES (?,'virustotal','{"verdict":"malicious"}','2026-01-01T00:00:00Z')`, sha); err != nil {
		t.Fatal(err)
	}
	if history, err := s.PayloadIntelHistory(sha, "virustotal", 0); err != nil || len(history) != 0 {
		t.Fatalf("legacy cache row invented history: %+v %v", history, err)
	}
	if rec, found, err := s.GetPayloadIntel(sha, "virustotal"); err != nil || !found || rec.Payload != `{"verdict":"malicious"}` {
		t.Fatalf("legacy cache row lost: %+v %v %v", rec, found, err)
	}
	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	if err := s.PutPayloadIntel(sha, "virustotal", payloadIntelTestPayload(t, true, "malicious", 9, 3, "trojan.mirai", nil, now)); err != nil {
		t.Fatal(err)
	}
	if history, err := s.PayloadIntelHistory(sha, "virustotal", 0); err != nil || len(history) != 1 {
		t.Fatalf("new observation history = %+v %v", history, err)
	}
	if claims, err := s.PayloadIntelClaims(sha); err != nil || len(claims) != 0 {
		t.Fatalf("empty claims = %+v %v", claims, err)
	}
}

func TestResearchPayloadIntelClaimsDistinctBoundedAndValidated(t *testing.T) {
	s := newTestStore(t, "payload-claims.db")
	sha := strings.Repeat("d", 64)

	alias, err := s.PutPayloadIntelClaim(sha, PayloadClaimFamilyAlias, "mirai", "")
	if err != nil {
		t.Fatalf("put alias: %v", err)
	}
	if alias.Type != PayloadClaimFamilyAlias || alias.Value != "mirai" || alias.Source != "operator" {
		t.Errorf("alias = %+v", alias)
	}
	duplicate, err := s.PutPayloadIntelClaim(sha, PayloadClaimFamilyAlias, "mirai", "")
	if err != nil || !duplicate.CreatedAt.Equal(alias.CreatedAt) {
		t.Errorf("duplicate alias = %+v, %v (want idempotent)", duplicate, err)
	}

	report := "https://example.test/reports/exact-hash"
	if _, err := s.PutPayloadIntelClaim(sha, PayloadClaimReportReference, report, "analyst"); err != nil {
		t.Fatalf("put report: %v", err)
	}
	claims, err := s.PayloadIntelClaims(sha)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 2 {
		t.Fatalf("claims = %d, want 2 distinct kinds: %+v", len(claims), claims)
	}

	bad := []struct {
		name, sha, kind, value, source string
	}{
		{"unknown kind", sha, "family", "x", ""},
		{"report not URL", sha, PayloadClaimReportReference, "example.test/x", ""},
		{"report ftp", sha, PayloadClaimReportReference, "ftp://example.test/x", ""},
		{"report credentials", sha, PayloadClaimReportReference, "https://user:pass@example.test/x", ""},
		{"report control", sha, PayloadClaimReportReference, "https://example.test/a\nb", ""},
		{"alias empty", sha, PayloadClaimFamilyAlias, "   ", ""},
		{"alias control", sha, PayloadClaimFamilyAlias, "bad\nalias", ""},
		{"alias too long", sha, PayloadClaimFamilyAlias, strings.Repeat("a", 129), ""},
		{"source too long", sha, PayloadClaimFamilyAlias, "mirai", strings.Repeat("s", 65)},
		{"short sha", "abc", PayloadClaimFamilyAlias, "mirai", ""},
		{"non hex sha", strings.Repeat("z", 64), PayloadClaimFamilyAlias, "mirai", ""},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.PutPayloadIntelClaim(tc.sha, tc.kind, tc.value, tc.source); !errors.Is(err, ErrPayloadIntelClaimInvalid) {
				t.Fatalf("err = %v, want ErrPayloadIntelClaimInvalid", err)
			}
		})
	}

	for i := range payloadIntelClaimCap + 3 {
		if _, err := s.PutPayloadIntelClaim(sha, PayloadClaimFamilyAlias, "alias-"+strings.Repeat("z", i+1), ""); err != nil {
			t.Fatalf("put alias %d: %v", i, err)
		}
	}
	claims, err = s.PayloadIntelClaims(sha)
	if err != nil {
		t.Fatal(err)
	}
	aliases := 0
	hasOldest := false
	for _, claim := range claims {
		if claim.Type != PayloadClaimFamilyAlias {
			continue
		}
		aliases++
		if claim.Value == "mirai" {
			hasOldest = true
		}
	}
	if aliases != payloadIntelClaimCap {
		t.Errorf("aliases = %d, cap = %d", aliases, payloadIntelClaimCap)
	}
	if hasOldest {
		t.Error("oldest alias should have been evicted")
	}
}

func TestResearchPayloadIntelClaimsPerHash(t *testing.T) {
	s := newTestStore(t, "payload-claims-per-hash.db")
	shaA := strings.Repeat("e", 64)
	shaB := strings.Repeat("f", 64)
	if _, err := s.PutPayloadIntelClaim(shaA, PayloadClaimFamilyAlias, "mirai", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutPayloadIntelClaim(shaB, PayloadClaimFamilyAlias, "gafgyt", ""); err != nil {
		t.Fatal(err)
	}
	claimsA, _ := s.PayloadIntelClaims(shaA)
	claimsB, _ := s.PayloadIntelClaims(shaB)
	if len(claimsA) != 1 || claimsA[0].Value != "mirai" {
		t.Errorf("claims A = %+v", claimsA)
	}
	if len(claimsB) != 1 || claimsB[0].Value != "gafgyt" {
		t.Errorf("claims B = %+v", claimsB)
	}
}
