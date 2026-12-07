package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestCampaignTrailOmissionSplitsTransitiveActorChain(t *testing.T) {
	s := newTestStore(t, "campaign-trail.db")
	const id = "c-0123456789ab"
	members := []CampaignMemberRow{
		{ActorID: "e", Reasons: `[{"kind":"script","value":"bridge"}]`},
		{ActorID: "d", Reasons: `[{"kind":"script","value":"bridge","firstSeen":"2026-05-04T00:00:00Z"}]`},
		{ActorID: "c", Reasons: `[{"Kind":"ssh_key","Value":"key"},{"Kind":"script","Value":"bridge","FirstSeen":"2026-05-04T01:00:00+02:00"}]`},
		{ActorID: "b", Reasons: `[{"kind":"ssh_key","value":"key"},{"kind":"payload","value":"file"}]`},
		{ActorID: "a", Reasons: `[{"kind":"payload","value":"file"}]`},
	}
	row := CampaignRow{ID: id, Actors: len(members), AnchorKind: "payload", AnchorValue: "file", Members: members}
	trail := readCampaignTrailFixture(t, s, row)
	if !trail.Complete || trail.ActorCount != 5 || !slices.Equal(trail.BaselineGroups, []int{5}) {
		t.Fatalf("baseline = %+v, want all five actors connected", trail)
	}
	if trail.Weakest == nil || trail.Weakest.Kind != "script" || trail.Weakest.Value != "bridge" || !slices.Equal(trail.Weakest.Groups, []int{3, 1, 1}) {
		t.Fatalf("weakest = %+v, want the sole script value to split the chain into 3, 1 and 1", trail.Weakest)
	}
	if trail.Anchor == nil || *trail.Anchor != (CampaignTrailValue{Kind: "payload", Value: "file"}) {
		t.Fatalf("anchor = %+v", trail.Anchor)
	}
	if len(trail.Links) != 3 || trail.Links[0].Kind != "payload" || trail.Links[1].Kind != "script" || trail.Links[2].Kind != "ssh_key" {
		t.Fatalf("links = %+v, want deterministic kind/value order", trail.Links)
	}
	if link := trail.Links[1]; !slices.Equal(link.Actors, []string{"c", "d", "e"}) || link.FirstSeen != "2026-05-03T23:00:00Z" {
		t.Fatalf("script link = %+v, want all three supporters and earliest stored time", link)
	}
}

func TestCampaignTrailRedundantOmissionRanksSupportThenValue(t *testing.T) {
	s := newTestStore(t, "campaign-trail.db")
	const id = "c-0123456789ab"
	members := []CampaignMemberRow{
		{ActorID: "b", Reasons: `[{"kind":"script","value":"c-tie"},{"kind":"script","value":"b-tie"},{"kind":"script","value":"a-wide"}]`},
		{ActorID: "c", Reasons: `[{"kind":"script","value":"c-tie"},{"kind":"script","value":"a-wide"}]`},
		{ActorID: "a", Reasons: `[{"kind":"script","value":"b-tie"},{"kind":"script","value":"b-tie"},{"kind":"script","value":"a-wide"}]`},
	}
	trail := readCampaignTrailFixture(t, s, CampaignRow{ID: id, Actors: len(members), Members: members})
	if !trail.Complete || len(trail.Links) != 3 || trail.Links[0].Value != "a-wide" || trail.Links[1].Value != "b-tie" || trail.Links[2].Value != "c-tie" {
		t.Fatalf("trail = %+v, want sorted script links", trail)
	}
	if trail.Weakest == nil || trail.Weakest.Value != "b-tie" || !slices.Equal(trail.Weakest.Groups, []int{3}) || !slices.Equal(trail.BaselineGroups, []int{3}) {
		t.Fatalf("trail = %+v, weakest = %+v; want the first two-actor value omitted without changing reachability", trail, trail.Weakest)
	}
}

func TestCampaignTrailOmitsActorContextAndRepresentsDisconnectedOrEmpty(t *testing.T) {
	s := newTestStore(t, "campaign-trail.db")
	const id = "c-0123456789ab"
	const contextReasons = `{"kind":"hassh","value":"same"},{"kind":"host","value":"same"},{"kind":"ssh_client","value":"same"},{"kind":"ip","value":"same"}`
	members := []CampaignMemberRow{
		{ActorID: "a", Reasons: `[{"kind":"payload","value":"self"},{"kind":"payload","value":"self"},{"kind":"payload","value":"exact","label":"same"},` + contextReasons + `]`},
		{ActorID: "b", Reasons: `[{"kind":"payload","value":"exact ","label":"same"},` + contextReasons + `]`},
		{ActorID: "c", Reasons: `[{"kind":"ssh_key","value":"key"}]`},
		{ActorID: "d", Reasons: `[{"kind":"ssh_key","value":"key"},{"kind":"script","value":"exact"}]`},
		{ActorID: "e", Reasons: `[]`},
	}
	trail := readCampaignTrailFixture(t, s, CampaignRow{ID: id, Actors: len(members), Members: members})
	if !trail.Complete || trail.ActorCount != 5 || !slices.Equal(trail.BaselineGroups, []int{2, 1, 1, 1}) || len(trail.Links) != 1 ||
		trail.Links[0].Value != "key" || !slices.Equal(trail.Links[0].Actors, []string{"c", "d"}) {
		t.Fatalf("trail = %+v; only the two actors sharing the exact key should link", trail)
	}
	if trail.Weakest == nil || !slices.Equal(trail.Weakest.Groups, []int{1, 1, 1, 1, 1}) {
		t.Fatalf("weakest = %+v, want all isolated actors", trail.Weakest)
	}

	trail = readCampaignTrailFixture(t, s, CampaignRow{ID: id, Name: "Retained name"})
	if !trail.Complete || trail.ActorCount != 0 || trail.Links == nil || len(trail.Links) != 0 ||
		trail.BaselineGroups == nil || len(trail.BaselineGroups) != 0 || trail.Weakest != nil {
		t.Fatalf("trail = %+v, want a complete named empty campaign with explicit empty arrays", trail)
	}
}

func TestCampaignTrailWithholdsResultsForIncompleteMaterial(t *testing.T) {
	s := newTestStore(t, "campaign-trail.db")
	const id = "c-0123456789ab"
	const valid = `[{"kind":"payload","value":"shared"}]`
	base := []CampaignMemberRow{{ActorID: "a", Reasons: valid}, {ActorID: "b", Reasons: valid}}
	for _, tc := range []struct {
		name, raw string
	}{
		{"unavailable reasons", ""},
		{"null reasons", "null"},
		{"invalid array member", `[{"kind":"ssh_key"}]`},
		{"corrupt suffix", `[] false`},
		{"oversized reasons row", "[" + strings.Repeat(" ", maxCampaignTrailBytes) + "]"},
		{"too many reasons", `[ ` + strings.Repeat(`{"kind":"payload","value":"shared"},`, maxCampaignTrailReasons) + `{"kind":"payload","value":"shared"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			members := append(slices.Clone(base), CampaignMemberRow{ActorID: "c", Reasons: tc.raw})
			trail := readCampaignTrailFixture(t, s, CampaignRow{ID: id, Actors: len(members), Members: members})
			assertIncompleteCampaignTrail(t, trail, len(members))
		})
	}
	t.Run("missing actor", func(t *testing.T) {
		trail := readCampaignTrailFixture(t, s, CampaignRow{ID: id, Actors: len(base) + 1, Members: base})
		assertIncompleteCampaignTrail(t, trail, len(base))
	})
	t.Run("too many members", func(t *testing.T) {
		members := make([]CampaignMemberRow, maxCampaignTrailActors+1)
		for i := range members {
			members[i] = CampaignMemberRow{ActorID: fmt.Sprintf("actor-%d", i), Reasons: `[]`}
		}
		trail := readCampaignTrailFixture(t, s, CampaignRow{ID: id, Actors: len(members), Members: members})
		assertIncompleteCampaignTrail(t, trail, len(members))
	})
	t.Run("cumulative byte limit", func(t *testing.T) {
		padded := valid + strings.Repeat(" ", maxCampaignTrailBytes/2)
		members := []CampaignMemberRow{{ActorID: "a", Reasons: padded}, {ActorID: "b", Reasons: padded}}
		trail := readCampaignTrailFixture(t, s, CampaignRow{ID: id, Actors: len(members), Members: members})
		assertIncompleteCampaignTrail(t, trail, len(members))
	})
}

func readCampaignTrailFixture(t *testing.T, s *Store, row CampaignRow) CampaignTrail {
	t.Helper()
	ctx := context.Background()
	if err := s.SaveGrouping(ctx, []CampaignRow{row}, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	trail, err := s.GetCampaignTrail(ctx, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	return trail
}

func assertIncompleteCampaignTrail(t *testing.T, trail CampaignTrail, actorCount int) {
	t.Helper()
	if trail.Complete || trail.ActorCount != actorCount || trail.Reason == "" || trail.Links == nil || len(trail.Links) != 0 ||
		trail.BaselineGroups == nil || len(trail.BaselineGroups) != 0 || trail.Weakest != nil {
		t.Fatalf("trail = %+v, want %d recorded actors and no graph results", trail, actorCount)
	}
}
