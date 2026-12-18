package store

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRefusesNewerSchemaWithoutChangingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL); INSERT INTO schema_migrations VALUES(?, 'future')", LatestSnapshotSchema+1); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if st != nil {
		st.Close()
	}
	if err == nil || !errors.Is(err, ErrDatabaseSchema) {
		t.Errorf("expected unsupported schema, got %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("refused database was changed")
	}
}

func TestSnapshotRequiresCampaignEditsForCurrentSchema(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "source.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("DROP TABLE campaign_edits"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := SnapshotDatabase(t.Context(), path, filepath.Join(root, "copy.db")); !errors.Is(err, ErrSnapshotSchema) {
		t.Fatalf("incomplete current schema was not refused: %v", err)
	}
}
