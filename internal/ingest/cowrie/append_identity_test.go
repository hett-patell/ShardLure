package cowrie

import (
	"os"
	"testing"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestAppendDistinguishesSameTimeFileAndListenerEvidence(t *testing.T) {
	st := openTestStore(t)
	defer st.Close()
	original := `{"eventid":"cowrie.session.file_upload","timestamp":"2026-12-12T12:00:00Z","src_ip":"192.0.2.10","session":"s","filename":"manual.pdf","shasum":"aaaa","sftp_close_reason":"closed"}`
	path := writeTempCowrieLog(t, original)
	appendLine(t, path, `{"eventid":"cowrie.session.file_upload","timestamp":"2026-12-12T12:00:00Z","src_ip":"192.0.2.10","session":"s","filename":"appendix.pdf","shasum":"bbbb","sftp_close_reason":"closed"}`)
	appendLine(t, path, `{"eventid":"cowrie.session.file_upload","timestamp":"2026-12-12T12:00:00Z","src_ip":"192.0.2.10","session":"s","filename":"manual.pdf","shasum":"aaaa","sftp_close_reason":"connection_lost"}`)
	appendLine(t, path, `{"eventid":"cowrie.session.connect","timestamp":"2026-12-12T12:00:00Z","src_ip":"192.0.2.10","session":"s","src_port":40000,"dst_port":22}`)
	appendLine(t, path, `{"eventid":"cowrie.session.connect","timestamp":"2026-12-12T12:00:00Z","src_ip":"192.0.2.10","session":"s","src_port":40000,"dst_port":2022}`)
	// Distinct whitespace or port spelling does not make copied records new.
	appendLine(t, path, `{ "eventid": "cowrie.session.connect", "timestamp":"2026-12-12T12:00:00Z", "src_ip":"192.0.2.10", "session":"s", "src_port":40000, "dst_port":"2022" }`)
	if res, err := IngestFileAppend(st, path, nil); err != nil || res.Events != 5 {
		t.Errorf("first pass = %+v, %v; want five observations", res, err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := writeTempCowrieLog(t, string(content))
	if res, err := IngestFileAppend(st, copyPath, nil); err != nil || res.Events != 0 {
		t.Errorf("rotated copy = %+v, %v; want all duplicates", res, err)
	}
	events, err := st.EventsBySource(models.SourceCowrie)
	if err != nil || len(events) != 5 {
		t.Fatalf("stored = %d events, %v; want five", len(events), err)
	}
}
