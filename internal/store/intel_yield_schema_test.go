package store

import (
	"strings"
	"testing"
	"time"
)

func TestIntelYieldSchemaCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		ok      bool
	}{
		{"older", 29, false},
		{"first-compatible", 30, true},
		{"current", latestSchemaVersion, true},
		{"future", latestSchemaVersion + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t, "intel-yield-schema.db")
			if _, err := st.db.Exec("DELETE FROM schema_migrations; INSERT INTO schema_migrations(version,applied_at) VALUES(?,'fixture')", tc.version); err != nil {
				t.Fatal(err)
			}
			end := time.Now().UTC().Truncate(24 * time.Hour)
			report, err := st.SevenDayIntelYield(t.Context(), end)
			if tc.ok {
				if err != nil || report.SchemaVersion == 0 {
					t.Fatalf("compatible schema %d rejected: %v", tc.version, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "unsupported sensor database schema") || report.SchemaVersion != 0 {
				t.Fatalf("incompatible schema %d did not fail clearly: %v", tc.version, err)
			}
			var version int
			if err := st.db.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil || version != tc.version {
				t.Fatalf("report changed schema stamp: %d, %v", version, err)
			}
		})
	}
}
