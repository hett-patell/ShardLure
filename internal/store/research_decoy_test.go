package store

import (
	"context"
	"testing"
	"time"
)

func TestResearchDecoyEvidenceEmptyCatalog(t *testing.T) {
	st := newTestStore(t, "decoy-empty.db")
	since := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	got, err := st.DecoyEvidenceBetween(context.Background(), since, since.Add(time.Hour), 50)
	if err != nil {
		t.Fatalf("DecoyEvidenceBetween: %v", err)
	}
	if got.Total != 0 || got.Sessions != 0 || len(got.Observations) != 0 {
		t.Fatalf("empty window = %+v, want no observations", got)
	}
	if len(got.Assets) != len(DecoyAssets()) {
		t.Fatalf("asset metadata rows = %d, want %d", len(got.Assets), len(DecoyAssets()))
	}
	for _, asset := range got.Assets {
		if asset.Reads != 0 || asset.Denied != 0 || asset.Transfers != 0 || !asset.LastSeen.IsZero() {
			t.Fatalf("empty asset %+v must have zero counts and no last-seen", asset)
		}
	}
}

func TestResearchDecoyEvidenceWindowCountsAndBounds(t *testing.T) {
	st := newTestStore(t, "decoy-populated.db")
	base := time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC)
	batch := []DecoyObservation{
		{TS: base, SessionID: "s1", SrcIP: "192.0.2.10", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead},
		{TS: base.Add(time.Minute), SessionID: "s1", SrcIP: "192.0.2.10", AssetID: "opt_app_env", Evidence: DecoyEvidenceObservedTransfer},
		{TS: base.Add(2 * time.Minute), SessionID: "s2", SrcIP: "2001:db8::5", AssetID: "root_bash_history", Evidence: DecoyEvidenceDenied},
		// Duplicate of the first event: a re-read cowrie line must be a no-op.
		{TS: base, SessionID: "s1", SrcIP: "192.0.2.10", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead},
		// Outside the selected window on both sides.
		{TS: base.Add(-time.Nanosecond), SessionID: "old", SrcIP: "192.0.2.11", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead},
		{TS: base.Add(time.Hour), SessionID: "new", SrcIP: "192.0.2.12", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead},
	}
	inserted, err := st.RecordDecoyObservations(context.Background(), batch)
	if err != nil {
		t.Fatalf("RecordDecoyObservations: %v", err)
	}
	if inserted != 5 {
		t.Fatalf("inserted = %d, want 5 unique rows (including out-of-window evidence)", inserted)
	}
	again, err := st.RecordDecoyObservations(context.Background(), batch[:1])
	if err != nil || again != 0 {
		t.Fatalf("repeat insert = %d, %v; want 0, nil", again, err)
	}

	got, err := st.DecoyEvidenceBetween(context.Background(), base, base.Add(time.Hour), 2)
	if err != nil {
		t.Fatalf("DecoyEvidenceBetween: %v", err)
	}
	if got.Total != 3 || got.Sessions != 2 {
		t.Fatalf("window metadata = total %d sessions %d, want 3 and 2", got.Total, got.Sessions)
	}
	if len(got.Observations) != 2 {
		t.Fatalf("bounded observations = %d, want 2", len(got.Observations))
	}
	if first := got.Observations[0]; first.SessionID != "s2" || first.AssetID != "root_bash_history" || first.Evidence != DecoyEvidenceDenied {
		t.Fatalf("newest observation = %+v", first)
	}

	want := map[string]DecoyAssetEvidence{}
	for _, asset := range got.Assets {
		want[asset.Asset.ID] = asset
	}
	if a := want["opt_app_env"]; a.Reads != 1 || a.Denied != 0 || a.Transfers != 1 || !a.LastSeen.Equal(base.Add(time.Minute)) {
		t.Fatalf("opt_app_env coverage = %+v", a)
	}
	if a := want["root_bash_history"]; a.Reads != 0 || a.Denied != 1 || a.Transfers != 0 || !a.LastSeen.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("root_bash_history coverage = %+v", a)
	}
	if a := want["home_ubuntu_aws_config"]; a.Reads+a.Denied+a.Transfers != 0 || !a.LastSeen.IsZero() {
		t.Fatalf("unobserved declared asset = %+v", a)
	}
}

func TestResearchDecoyEvidenceRejectsInvalidRows(t *testing.T) {
	st := newTestStore(t, "decoy-invalid.db")
	base := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	valid := DecoyObservation{TS: base, SessionID: "s1", SrcIP: "192.0.2.10", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead}
	cases := []struct {
		name string
		obs  DecoyObservation
	}{
		{"missing timestamp", DecoyObservation{SessionID: "s1", SrcIP: "192.0.2.10", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead}},
		{"missing session", DecoyObservation{TS: base, SrcIP: "192.0.2.10", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead}},
		{"missing source", DecoyObservation{TS: base, SessionID: "s1", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead}},
		{"bad source", DecoyObservation{TS: base, SessionID: "s1", SrcIP: "not-an-ip", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead}},
		{"undeclared asset", DecoyObservation{TS: base, SessionID: "s1", SrcIP: "192.0.2.10", AssetID: "../etc/passwd", Evidence: DecoyEvidenceEmulatedRead}},
		{"invalid mode", DecoyObservation{TS: base, SessionID: "s1", SrcIP: "192.0.2.10", AssetID: "opt_app_env", Evidence: "executed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := st.RecordDecoyObservations(context.Background(), []DecoyObservation{valid, tc.obs}); err == nil {
				t.Fatal("invalid observation was accepted")
			}
			got, err := st.DecoyEvidenceBetween(context.Background(), base, base.Add(time.Hour), 10)
			if err != nil {
				t.Fatalf("DecoyEvidenceBetween: %v", err)
			}
			if got.Total != 0 {
				t.Fatalf("rejected batch left %d rows; transaction must roll back", got.Total)
			}
		})
	}
}

func TestResearchDecoyPurgeDoesNotCreateOptionalTable(t *testing.T) {
	st := newTestStore(t, "decoy-purge-empty.db")
	if err := st.MaintenancePurgeContext(context.Background(), 30); err != nil {
		t.Fatalf("MaintenancePurgeContext: %v", err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='decoy_file_observations'`).Scan(&n); err != nil {
		t.Fatalf("probe schema: %v", err)
	}
	if n != 0 {
		t.Fatal("maintenance created the optional decoy table without any recorded evidence")
	}
}

func TestResearchDecoyEvidencePurgedWithRetention(t *testing.T) {
	st := newTestStore(t, "decoy-purge.db")
	now := time.Now().UTC()
	old := DecoyObservation{TS: now.AddDate(0, 0, -10), SessionID: "old-session", SrcIP: "192.0.2.30", AssetID: "opt_app_env", Evidence: DecoyEvidenceEmulatedRead}
	fresh := DecoyObservation{TS: now.Add(-time.Hour), SessionID: "new-session", SrcIP: "192.0.2.31", AssetID: "root_bash_history", Evidence: DecoyEvidenceDenied}
	if _, err := st.RecordDecoyObservations(context.Background(), []DecoyObservation{old, fresh}); err != nil {
		t.Fatalf("RecordDecoyObservations: %v", err)
	}
	if err := st.MaintenancePurgeContext(context.Background(), 7); err != nil {
		t.Fatalf("MaintenancePurgeContext: %v", err)
	}
	got, err := st.DecoyEvidenceBetween(context.Background(), now.AddDate(0, 0, -30), now.Add(time.Hour), 20)
	if err != nil {
		t.Fatalf("DecoyEvidenceBetween: %v", err)
	}
	if got.Total != 1 || len(got.Observations) != 1 || got.Observations[0].SessionID != "new-session" {
		t.Fatalf("retention kept the wrong decoy rows: %+v", got)
	}
}

func TestResearchDecoyAssetCatalogIsBounded(t *testing.T) {
	assets := DecoyAssets()
	if len(assets) != 11 {
		t.Fatalf("catalog size = %d, want the 11 planted bait files", len(assets))
	}
	seen := map[string]bool{}
	for _, asset := range assets {
		if asset.ID == "" || asset.Path == "" || seen[asset.ID] {
			t.Fatalf("invalid/duplicate catalog entry %+v", asset)
		}
		seen[asset.ID] = true
		if path, ok := DecoyAssetPath(asset.ID); !ok || path != asset.Path {
			t.Fatalf("DecoyAssetPath(%q) = %q, %v", asset.ID, path, ok)
		}
	}
	if _, ok := DecoyAssetPath("attacker-chosen-id"); ok {
		t.Fatal("catalog accepted an undeclared asset ID")
	}
}
