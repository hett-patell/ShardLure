package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCanaryReceiptsReopenAndSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shard.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if st != nil {
			st.Close()
		}
	}()
	now := time.Date(2026, 12, 18, 13, 0, 2, 123456789, time.FixedZone("local", 19800))
	key := sha256.Sum256([]byte("inert receipt"))
	ctx := t.Context()
	empty, err := st.RecentCanaryHits(ctx, 50)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("unused: %v, %v", empty, err)
	}
	before, err := readSnapshotInfo(ctx, st.db)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := before.TableCounts["canary_receipts"]; ok {
		t.Fatal("read created an optional table")
	}
	if err := st.RecordCanaryHit(ctx, key, "sensor-7", "Service runbook", now, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCanaryHit(ctx, key, "sensor-7", "Renamed runbook", now, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = nil
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := st.RecentCanaryHits(ctx, 1)
	if err != nil || len(r) != 1 || r[0].Sensor != "sensor-7" || r[0].Decoy != "Service runbook" || r[0].ReceivedAt != now.Add(time.Second).UTC() || r[0].TriggeredAt != now.UTC() {
		t.Fatalf("replay or UTC read %v %v", r, err)
	}
	dest := filepath.Join(t.TempDir(), "backup.db")
	info, err := SnapshotDatabase(ctx, path, dest)
	if err != nil || info.TableCounts["canary_receipts"] != 1 || info.Schema != before.Schema {
		t.Fatalf("snapshot: %+v, %v", info, err)
	}
	restored, err := Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	restoredRows, err := restored.RecentCanaryHits(ctx, 1)
	if err != nil || len(restoredRows) != 1 || restoredRows[0] != r[0] {
		t.Fatalf("restored receipts: %v, %v", restoredRows, err)
	}
}

func TestCanaryReceiptRetentionAndLimits(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "shard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	base := time.Now().UTC()
	for i := range 1005 {
		// Distinct trigger times with equal receipt times exercise the stable
		// insertion tiebreaker without confusing delayed reports with new ones.
		k := sha256.Sum256([]byte(fmt.Sprint(i)))
		if err := st.RecordTypedCanaryHit(t.Context(), []string{"http", "dns", "mcp", "credit_card", "decoy_ai"}[i%5], k, "sensor", "decoy", base.Add(-time.Duration(i)*time.Second), base); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := st.db.QueryRow("SELECT count(*) FROM canary_receipts").Scan(&n); err != nil || n != 1000 {
		t.Fatalf("retained %d: %v", n, err)
	}
	for _, tc := range []struct{ limit, want int }{{500, 50}, {1, 1}, {0, 20}, {-1, 20}} {
		h, err := st.RecentCanaryHits(t.Context(), tc.limit)
		if err != nil || len(h) != tc.want || h[0].TriggeredAt != base.Add(-1004*time.Second) {
			t.Fatalf("limit=%d rows=%d err=%v", tc.limit, len(h), err)
		}
	}
	// A report received earlier than all current rows cannot evict a newer receipt.
	k := sha256.Sum256([]byte("old delivery"))
	if err := st.RecordCanaryHit(t.Context(), k, "sensor", "old", base.Add(-time.Hour), base.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow("SELECT count(*) FROM canary_receipts WHERE decoy='old'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("unexpected old receipt retained: %d %v", n, err)
	}
}

func TestCanaryReceiptValidationAndConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shard.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	key := sha256.Sum256([]byte("inert overlap"))
	now := time.Now().UTC()
	for _, bad := range []string{"", " leading", "https://example.invalid", "line\nbreak", strings.Repeat("x", 65), "bad!"} {
		if err := st.RecordCanaryHit(t.Context(), key, bad, "decoy", now, now); err == nil {
			t.Fatalf("accepted bad sensor %q", bad)
		}
		if err := st.RecordCanaryHit(t.Context(), key, "sensor", bad, now, now); err == nil {
			t.Fatalf("accepted bad decoy %q", bad)
		}
	}
	if err := st.RecordCanaryHit(t.Context(), key, "sensor", "decoy", time.Time{}, now); err == nil {
		t.Fatal("accepted zero time")
	}
	var g sync.WaitGroup
	for i := range 6 {
		w := []*Store{st, second}[i%2]
		g.Go(func() {
			if err := w.RecordCanaryHit(t.Context(), key, "sensor", "decoy", now, now); err != nil {
				t.Errorf("concurrent: %v", err)
			}
		})
	}
	g.Wait()
	got, err := st.RecentCanaryHits(t.Context(), 50)
	if err != nil || len(got) != 1 {
		t.Fatalf("duplicate: %+v %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := st.RecordCanaryHit(ctx, key, "sensor", "decoy", now, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled write: %v", err)
	}
	if _, err := st.RecentCanaryHits(ctx, 50); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled read: %v", err)
	}
}

const legacyCanarySchema = `CREATE TABLE canary_receipts(id INTEGER PRIMARY KEY,
	digest BLOB NOT NULL UNIQUE CHECK(typeof(digest)='blob' AND length(digest)=32),
	sensor TEXT NOT NULL, decoy TEXT NOT NULL, triggered_at TEXT NOT NULL, received_at TEXT NOT NULL);
	CREATE INDEX idx_canary_receipts_recent ON canary_receipts(received_at DESC,id DESC)`

func TestCanaryLegacyReadsAndTypedWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	ts := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	if _, err := s.db.Exec(legacyCanarySchema); err != nil {
		t.Fatal(err)
	}
	legacyInsert := `INSERT INTO canary_receipts(digest,sensor,decoy,triggered_at,received_at) VALUES (?,?,?,?,?)`
	key := sha256.Sum256([]byte("old identity"))
	if _, err := s.db.Exec(legacyInsert, key[:], "lab", "original", formatFixedUTC(ts), formatFixedUTC(ts)); err != nil {
		t.Fatal(err)
	}
	legacyRows, err := s.RecentCanaryHits(ctx, 5)
	if err != nil || len(legacyRows) != 1 || legacyRows[0].Kind != "http" {
		t.Fatalf("legacy read: %v %v", legacyRows, err)
	}
	if ok, err := s.columnExists("canary_receipts", "kind"); err != nil || ok {
		t.Fatal("read changed legacy schema", err)
	}
	for _, bad := range []string{"HTTP", "", "unknown", "mcp ", "local_ai"} {
		if !errors.Is(s.RecordTypedCanaryHit(ctx, bad, key, "lab", "decoy", ts, ts), errInvalidCanaryReceipt) {
			t.Errorf("accepted %q", bad)
		}
	}
	if ok, err := s.columnExists("canary_receipts", "kind"); err != nil || ok {
		t.Fatal("bad input changed legacy schema", err)
	}
	kinds := []string{"http", "dns", "mcp", "credit_card", "decoy_ai"}
	for _, kind := range kinds {
		for i := range 2 {
			if err := s.RecordTypedCanaryHit(ctx, kind, key, "lab", "new", ts, ts.Add(time.Duration(i)*time.Minute)); err != nil {
				t.Fatal(kind, err)
			}
		}
	}
	key2 := sha256.Sum256([]byte("older writer"))
	if _, err := s.db.Exec(legacyInsert, key2[:], "lab", "old writer", formatFixedUTC(ts), formatFixedUTC(ts)); err != nil {
		t.Fatal("old writer", err)
	}
	rows, err := s.RecentCanaryHits(ctx, 50)
	if err != nil || len(rows) != 6 {
		t.Fatalf("typed receipts: %v %v", rows, err)
	}
	if rows[0].Kind != "http" || rows[0].Decoy != "old writer" {
		t.Fatalf("old writer lost: %+v", rows[0])
	}
	for i, kind := range kinds {
		row := rows[len(rows)-1-i]
		if row.Kind != kind || row.ReceivedAt != ts || (i == 0 && row.Decoy != "original") {
			t.Errorf("%s original receipt lost: %+v", kind, row)
		}
	}
	dest := filepath.Join(t.TempDir(), "backup.db")
	info, err := SnapshotDatabase(ctx, path, dest)
	if err != nil || info.TableCounts["canary_receipts"] != 6 || info.Schema != 31 {
		t.Fatalf("snapshot %+v: %v", info, err)
	}
	restored, err := Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	hits, err := restored.RecentCanaryHits(ctx, 50)
	if err != nil || len(hits) != len(rows) {
		t.Fatalf("restored %v %v", hits, err)
	}
	for i := range rows {
		if hits[i] != rows[i] {
			t.Errorf("restored %+v != %+v", hits[i], rows[i])
		}
	}
}

func TestCanaryConcurrentLegacyUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	const writers = 4
	var stores [writers]*Store
	for i := range stores {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		stores[i] = s
		t.Cleanup(func() { s.Close() })
	}
	if _, err := stores[0].db.Exec(legacyCanarySchema); err != nil {
		t.Fatal(err)
	}
	for _, s := range stores {
		if _, err := s.RecentCanaryHits(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	ts := time.Now().UTC()
	for i, s := range stores {
		wg.Go(func() {
			<-start
			if err := s.RecordTypedCanaryHit(t.Context(), "dns", [32]byte{byte(i + 1)}, "lab", "decoy", ts, ts); err != nil {
				t.Errorf("writer %d: %v", i, err)
			}
		})
	}
	close(start)
	wg.Wait()
	hits, err := stores[0].RecentCanaryHits(t.Context(), writers)
	if err != nil || len(hits) != writers {
		t.Fatalf("got %d after migration: %v", len(hits), err)
	}
	for _, h := range hits {
		if h.Kind != "dns" {
			t.Fatalf("unexpected kind: %s", h.Kind)
		}
	}
}

func TestCanaryCreditLabelsNeverContainDigits(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "receipts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	ts := time.Now().UTC()
	digest := sha256.Sum256([]byte("fixture"))
	for _, bad := range []string{"lab1", "demo-123", "fixture 009", "2"} {
		for _, labels := range [][2]string{{bad, "decoy"}, {"lab", bad}} {
			if err := s.RecordTypedCanaryHit(ctx, "credit_card", digest, labels[0], labels[1], ts, ts); !errors.Is(err, errInvalidCanaryReceipt) {
				t.Fatalf("accepted numeric card label %q", bad)
			}
		}
	}
	if err := s.RecordTypedCanaryHit(ctx, "credit_card", digest, "lab-west", "Billing fixture", ts, ts); err != nil {
		t.Fatal(err)
	}
	// A hand-edited row still must not reach the authenticated projection.
	if _, err := s.db.Exec("UPDATE canary_receipts SET sensor='lab2'"); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.RecentCanaryHits(ctx, 20); rows != nil || !errors.Is(err, errInvalidCanaryReceipt) {
		t.Fatal("corrupt labels escaped")
	}
}
