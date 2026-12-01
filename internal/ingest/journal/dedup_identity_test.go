package journal

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func TestBatchDedupPreservesParallelJournalAttempts(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "dedup.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := models.Event{TS: time.Now(), Source: models.SourceJournal, Kind: models.KindFailedPass, SrcIP: "8.8.8.8", Username: "root", SrcPort: 123, Raw: "port 123"}
	second := base
	second.SrcPort = 124
	second.Raw = "port 124"
	third := base
	third.Raw = "port 123 repeated pid"
	for pass := range 2 {
		page := newJournalPage(s, nil, true)
		for _, e := range []*models.Event{&base, &second, &third, &base} {
			row := *e
			if err := page.add(t.Context(), &row, len(row.Raw), store.IngestState{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := page.flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		r := page.result
		if pass == 0 && (r.Events != 3 || r.Duplicates != 1 || r.Actors != 1) || pass == 1 && (r.Events != 0 || r.Duplicates != 4 || r.Actors != 0) {
			t.Fatalf("distinct and replayed rows on pass %d: %+v", pass, r)
		}
	}
}
