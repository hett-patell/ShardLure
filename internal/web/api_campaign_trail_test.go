package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
)

func TestCampaignTrailRouteResolvesAliasesAndGuardsReads(t *testing.T) {
	s, st := hasshTestServer(t)
	const token = "trail-secret"
	if err := s.keys.Set(settings.KeyDashToken, token); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.registerCampaignRoutes(mux)
	const id, alias = "c-0123456789ab", "c-111111111111"
	const path = "/api/intel/campaign/evidence?id="
	const script = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	rows := []store.CampaignRow{{ID: id, Actors: 2, AnchorKind: "script", AnchorValue: script, Members: []store.CampaignMemberRow{
		{ActorID: "cowrie:a", Reasons: `[{"kind":"script","value":"` + script + `","label":"not part of the trail"}]`},
		{ActorID: "cowrie:b", Reasons: `[{"kind":"script","value":"` + script + `","firstSeen":"2026-12-01T23:00:00Z"}]`},
	}}}
	if err := st.SaveGrouping(context.Background(), rows, nil, map[string]string{alias: "c-222222222222", "c-222222222222": id}, 0); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, id, auth string
		status                 int
	}{
		{"no auth", http.MethodGet, alias, "", http.StatusUnauthorized},
		{"write refused", http.MethodPost, alias, token, http.StatusMethodNotAllowed},
		{"head", http.MethodHead, alias, token, http.StatusOK},
		{"missing id", http.MethodGet, "", token, http.StatusBadRequest},
		{"wrong format", http.MethodGet, "c-0123456789AB", token, http.StatusBadRequest},
		{"absent campaign", http.MethodGet, "c-999999999999", token, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, path+tc.id, nil)
			if tc.auth != "" {
				req.Header.Set("X-ShardLure-Token", tc.auth)
			}
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, req)
			if res.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", res.Code, tc.status, res.Body)
			}
			if tc.status == http.StatusMethodNotAllowed && res.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("Allow = %q", res.Header().Get("Allow"))
			}
		})
	}

	req := httptest.NewRequest(http.MethodGet, path+alias, nil)
	req.Header.Set("X-ShardLure-Token", token)
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, req)
	if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(res.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET = %d %v (%s)", res.Code, res.Header(), res.Body)
	}
	type evidenceValue struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	var out struct {
		ID             string         `json:"id"`
		ActorCount     int            `json:"actorCount"`
		Complete       bool           `json:"complete"`
		BaselineGroups []int          `json:"baselineGroups"`
		Anchor         *evidenceValue `json:"anchor"`
		Links          []struct {
			evidenceValue
			Actors    []string `json:"actors"`
			FirstSeen string   `json:"firstSeen"`
		} `json:"links"`
		Weakest *struct {
			evidenceValue
			Groups []int `json:"groups"`
		} `json:"weakest"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	want := evidenceValue{Kind: "script", Value: script}
	if out.ID != id || !out.Complete || out.ActorCount != 2 || out.Anchor == nil || *out.Anchor != want ||
		!slices.Equal(out.BaselineGroups, []int{2}) || len(out.Links) != 1 || out.Weakest == nil {
		t.Fatalf("alias response = %s", res.Body)
	}
	link := out.Links[0]
	if link.evidenceValue != want || !slices.Equal(link.Actors, []string{"cowrie:a", "cowrie:b"}) || link.FirstSeen != "2026-12-01T23:00:00Z" ||
		out.Weakest.evidenceValue != want || !slices.Equal(out.Weakest.Groups, []int{1, 1}) || strings.Contains(res.Body.String(), "not part of the trail") {
		t.Fatalf("evidence response = %s", res.Body)
	}
}

func TestCampaignTrailStoreErrorIsSanitized(t *testing.T) {
	s, st := hasshTestServer(t)
	mux := http.NewServeMux()
	s.registerCampaignRoutes(mux)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/intel/campaign/evidence?id=c-0123456789ab", nil))
	if res.Code != http.StatusInternalServerError || strings.TrimSpace(res.Body.String()) != http.StatusText(http.StatusInternalServerError) {
		t.Fatalf("GET = %d (%s), want a generic database error response", res.Code, res.Body)
	}
}
