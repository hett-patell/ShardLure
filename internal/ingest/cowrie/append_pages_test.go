package cowrie

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestAppendRetainsCommittedPagesWhenLaterInsertFails(t *testing.T) {
	st := openTestStore(t)
	defer st.Close()

	// More than one page of small, ordinary connection records. The only
	// failure is a simulated local database write failure on the last page.
	var firstPage strings.Builder
	for i := range 1024 {
		fmt.Fprintf(&firstPage, "{\"eventid\":\"cowrie.session.connect\",\"timestamp\":\"2026-12-12T12:00:00Z\",\"src_ip\":\"192.0.2.10\",\"session\":\"page-%d\"}\n", i)
	}
	final := `{"eventid":"cowrie.session.connect","timestamp":"2026-12-12T12:00:01Z","src_ip":"192.0.2.10","session":"later"}` + "\n"
	path := writeTempCowrieLog(t, "")
	if err := os.WriteFile(path, []byte(firstPage.String()+final), 0600); err != nil {
		t.Fatal(err)
	}
	err := st.WithTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TRIGGER test_fail_last_page BEFORE INSERT ON events
WHEN NEW.session_id='later' BEGIN SELECT RAISE(ABORT,'simulated write failure'); END`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := IngestFileAppend(st, path, nil); err == nil || !strings.Contains(err.Error(), "simulated write failure") {
		t.Fatalf("want simulated write failure, got %v", err)
	}
	pos, found, err := st.GetIngestState(t.Context(), models.SourceCowrie, path)
	if err != nil || !found || pos.Offset != int64(firstPage.Len()) {
		t.Errorf("checkpoint after last-page failure = %+v, %t, %v; want offset %d", pos, found, err, firstPage.Len())
	}
	events, err := st.EventsBySource(models.SourceCowrie)
	if err != nil || len(events) != 1024 {
		t.Errorf("prior pages not durable: %d events, %v", len(events), err)
	}

	if err := st.WithTx(func(tx *sql.Tx) error {
		_, err := tx.Exec("DROP TRIGGER test_fail_last_page")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	res, err := IngestFileAppend(st, path, nil)
	if err != nil || res.Events != 1 || res.Actors != 1 {
		t.Errorf("resume should only add the previously failed record: %+v, %v", res, err)
	}
}
