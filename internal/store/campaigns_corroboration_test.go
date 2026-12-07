package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCampaignCorroborationCountsObservedValuesBeyondMemberCap(t *testing.T) {
	s := newTestStore(t, "campaign-corroboration.db")
	ctx := context.Background()
	oldCap := campaignDetailCap
	campaignDetailCap = 1
	t.Cleanup(func() { campaignDetailCap = oldCap })
	const id = "c-observed"
	row := CampaignRow{ID: id, AnchorKind: "ssh_key", AnchorValue: "anchor", Actors: 4,
		Members: []CampaignMemberRow{
			{ActorID: "a", Reasons: `[{"Kind":"ssh_key","Value":"anchor"},{"Kind":"ssh_key","Value":"anchor"},{"Kind":"payload","Value":"shared","Label":"a"},{"Kind":"payload","Value":"shared"},{"Kind":"payload","Value":"second"},{"Kind":"script","Value":"also-shared"}]`},
			{ActorID: "b", Reasons: `[{"kind":"payload","value":"shared","label":"b"},{"kind":"payload","value":"second"},{"kind":"script","value":"also-shared"},{"kind":"ssh_key"},"not a reason"]`},
			{ActorID: "c", Reasons: `[{"Kind":"payload","Value":"shared"},{"Kind":"ssh_key"}]`},
			{ActorID: "d", Reasons: `not JSON`},
		}}
	if err := s.SaveGrouping(ctx, []CampaignRow{row}, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	want := CampaignObservedLinks{Payloads: 2, Scripts: 1}
	list, err := s.ListCampaigns(ctx, 1)
	if err != nil || len(list) != 1 || list[0].ObservedLinks != want {
		t.Fatalf("list links: %+v, err=%v; want %+v", list, err, want)
	}
	d, err := s.GetCampaign(ctx, id)
	if err != nil || len(d.Members) != 1 || d.MembersTotal != 4 || d.ObservedLinks != want || d.AnchorValue != "anchor" {
		t.Fatalf("detail links: %+v, err=%v; want %+v despite the one shown member", d, err, want)
	}
}

func TestCampaignCorroborationBehaviorLeadsKeepSessionsUnassigned(t *testing.T) {
	s := newTestStore(t, "behavior-leads.db")
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	since := now.Add(-24 * time.Hour)
	before, recent := now.Add(-25*time.Hour), now.Add(-2*time.Hour)
	for _, fp := range []string{"shared", "assigned", "recon", "single", "other"} {
		if _, err := s.db.Exec(`INSERT INTO scripts(fingerprint,normalized,display,command_count,distinctive,first_seen,last_seen)
VALUES(?,'not returned','not returned',5,?,?,?)`, fp, fp != "recon", formatFixedUTC(before), formatFixedUTC(now)); err != nil {
			t.Fatal(err)
		}
	}
	const actor, ipA, ipB, ipC = "cowrie:a", "203.0.113.1", "203.0.113.2", "203.0.113.3"
	add := func(id, fp, who, ip string, first, last time.Time, settled bool) {
		t.Helper()
		updated := formatFixedUTC(last)
		settledAt := updated
		if !settled {
			settledAt = formatFixedUTC(last.Add(-time.Minute)) // stale fingerprint on a pending session
		}
		if _, err := s.db.Exec(`INSERT INTO session_scripts(session_id,actor_id,src_ip,first_seen,last_seen,updated_at,settled_at,fingerprint)
VALUES(?,?,?,?,?,?,?,?)`, id, who, ip, formatFixedUTC(first), updated, updated, settledAt, fp); err != nil {
			t.Fatal(err)
		}
	}
	add("live-a", "shared", actor, ipA, recent, recent.Add(time.Minute), true)
	add("live-b", "shared", actor, ipB, recent.Add(time.Minute), recent.Add(2*time.Minute), true)
	add("live-c", "shared", actor, ipA, recent, recent.Add(time.Minute), true)
	add("old", "shared", "cowrie:outside", ipC, before, before, true)
	add("future", "shared", "cowrie:outside", ipC, now.Add(time.Hour), now.Add(time.Hour), true)
	add("pending", "shared", "cowrie:pending", ipC, recent, recent, false)
	add("linked-key", "shared", "cowrie:d", ipC, recent, recent, true)
	add("linked-payload", "shared", "cowrie:d", ipC, recent, recent, true)
	add("reason-key", "shared", "cowrie:d", ipC, recent, recent, true)
	add("reason-script", "shared", "cowrie:e", ipC, recent, recent, true)
	add("single", "single", actor, ipA, recent, recent, true)
	for i := range 2 {
		for _, fp := range []string{"assigned", "recon", "other"} {
			add(fmt.Sprintf("%s-%d", fp, i), fp, actor, ipA, recent, recent, true)
		}
	}
	addEvidence := func(session, kind, value, who, ip string) {
		t.Helper()
		ts := formatFixedUTC(recent)
		if _, err := s.db.Exec(`INSERT INTO campaign_evidence(kind,value,session_id,actor_id,src_ip,first_seen,last_seen)
VALUES(?,?,?,?,?,?,?)`, kind, value, session, who, ip, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	addEvidence("linked-key", "ssh_key", "owned-key", "cowrie:d", ipC)
	addEvidence("linked-payload", "payload", "owned-payload", "cowrie:d", ipC)
	addEvidence("reason-key", "ssh_key", "reported-key", "cowrie:d", ipC)
	multiIP := strings.Repeat("a", 64)
	oneIP := strings.Repeat("b", 64)
	addEvidence("live-a", "payload", multiIP, actor, ipA)
	addEvidence("live-b", "payload", multiIP, actor, ipB)
	addEvidence("live-a", "payload", oneIP, actor, ipA)
	addEvidence("live-c", "payload", oneIP, actor, ipA)
	addEvidence("linked-key", "payload", oneIP, "cowrie:d", ipC) // excluded IP cannot support it
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	addEvidence("live-a", "payload", emptyHash, actor, ipA)
	addEvidence("live-b", "payload", emptyHash, actor, ipB)
	const id = "c-existing"
	campaigns := []CampaignRow{{ID: id, Members: []CampaignMemberRow{
		{ActorID: actor, Reasons: `[{"Kind":"ssh_key","Value":"unrelated"}]`},
		{ActorID: "cowrie:d", Reasons: `[{"Kind":"ssh_key","Value":"reported-key"}]`},
		{ActorID: "cowrie:e", Reasons: `[{"Kind":"script","Value":"shared"}]`},
	}}}
	assignments := []CampaignAssignmentRow{
		{Kind: "script", Value: "assigned", CampaignID: id, Seq: 1},
		{Kind: "ssh_key", Value: "owned-key", CampaignID: id, Seq: 2},
		{Kind: "payload", Value: "owned-payload", CampaignID: id, Seq: 3},
	}
	if err := s.SaveGrouping(ctx, campaigns, assignments, nil, 0); err != nil {
		t.Fatal(err)
	}
	leads, err := s.ListBehaviorLeads(ctx, since, now, 10)
	want := BehaviorLead{Fingerprint: "shared", Sessions: 3, IPs: 2, Actors: 1, SupportingPayloads: 1,
		FirstSeen: recent, LastSeen: recent.Add(2 * time.Minute)}
	if err != nil || len(leads) != 2 || leads[0] != want || leads[1].Fingerprint != "other" || leads[1].Sessions != 2 || leads[1].IPs != 1 {
		t.Fatalf("leads: %+v, err=%v; want %+v followed by 'other'", leads, err, want)
	}
	limited, err := s.ListBehaviorLeads(ctx, since, now, 1)
	if err != nil || len(limited) != 1 || limited[0] != want {
		t.Fatalf("limited leads: %+v, err=%v; want %+v", limited, err, want)
	}
	stored, err := s.ListCampaigns(ctx, 10)
	if err != nil || len(stored) != 1 || stored[0].ID != id {
		t.Fatalf("reading leads must not change campaigns: %+v, %v", stored, err)
	}
}

func TestCampaignCorroborationBehaviorLeadsUseIndexedTimeScope(t *testing.T) {
	s := newTestStore(t, "behavior-leads-plan.db")
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+behaviorLeadsQuery, "since", "until", 10, "empty-payload-hash")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, reserved int
		var detail string
		if err := rows.Scan(&id, &parent, &reserved, &detail); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "SEARCH ss USING INDEX idx_session_scripts_last_seen (last_seen>? AND last_seen<?)") ||
		!strings.Contains(plan.String(), "SEARCH e USING INDEX idx_campaign_evidence_session") {
		t.Fatalf("expected indexed bounds and session evidence lookups:\n%s", &plan)
	}
}
