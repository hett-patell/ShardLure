package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

const (
	researchKeyTestToken = "research-keys-test-token"
	researchTestKey      = "SHA256:a3pXoOM5a2tpPZaM56vV25nc+/JCaTsQNGnx6Na1k8I"
	researchTestKey2     = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
)

const researchTestKeyMention = `printf '%s\n' 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBT1fubDzcjP8Ntf33MZwaTgCpwTQRaj7IrSvXO0lBU fixture'`

type researchKeysTestRow struct {
	Cells   []string `json:"cells"`
	Session string   `json:"session"`
	Script  string   `json:"script"`
}

type researchKeysTestTable struct {
	Title   string                `json:"title"`
	Columns []string              `json:"columns"`
	Rows    []researchKeysTestRow `json:"rows"`
}

type researchKeysTestResponse struct {
	Note   string                  `json:"note"`
	Tables []researchKeysTestTable `json:"tables"`
}

func researchKeysTestServer(t *testing.T) (*Server, *http.ServeMux, *store.Store) {
	t.Helper()
	s, st := hasshTestServer(t)
	if err := s.keys.Set(settings.KeyDashToken, researchKeyTestToken); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/intel/research/keys", s.handleResearchKeys)
	return s, mux, st
}

func getResearchKeys(t *testing.T, mux *http.ServeMux, token string) (*httptest.ResponseRecorder, researchKeysTestResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/intel/research/keys", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var resp researchKeysTestResponse
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v\n%s", err, rec.Body.String())
		}
	}
	return rec, resp
}

func researchKeysTable(t *testing.T, resp researchKeysTestResponse, titlePart string) researchKeysTestTable {
	t.Helper()
	for _, table := range resp.Tables {
		if strings.Contains(table.Title, titlePart) {
			return table
		}
	}
	t.Fatalf("no table whose title contains %q; tables=%+v", titlePart, resp.Tables)
	return researchKeysTestTable{}
}

func seedResearchDecoy(t *testing.T, st *store.Store, at time.Time) {
	t.Helper()
	if err := st.InsertEvent(&models.Event{
		TS: at, Source: models.SourceCowrie, Kind: models.KindCommand,
		SrcIP: "203.0.113.9", SessionID: "research-decoy", ActorID: "cowrie:research", Command: researchTestKeyMention,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordCampaignEvidence(context.Background(), 1000); err != nil {
		t.Fatal(err)
	}
}

func researchAcceptedLine(at time.Time, fingerprint string) string {
	return at.UTC().Format(time.RFC3339) + " arm sshd[123]: Accepted publickey for deploy from 198.51.100.27 port 52001 ssh2: ED25519 " + fingerprint
}

func seedResearchAccepted(t *testing.T, st *store.Store, at time.Time, raw string) {
	t.Helper()
	if err := st.InsertEvent(&models.Event{
		TS: at, Source: models.SourceJournal, Kind: models.KindAccepted,
		SrcIP: "198.51.100.27", Username: "deploy", Raw: raw,
	}); err != nil {
		t.Fatal(err)
	}
}

func writeResearchInventory(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key-inventory.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keyInventoryEnv, path)
	return path
}

func TestResearchKeysDecoyMentionNeverImpliesHostAcceptance(t *testing.T) {
	_, mux, st := researchKeysTestServer(t)
	t.Setenv(keyInventoryEnv, "")
	seedResearchDecoy(t, st, time.Now().UTC().Add(-time.Hour))

	rec, resp := getResearchKeys(t, mux, researchKeyTestToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	decoy := researchKeysTable(t, resp, "Decoy key mentions")
	if len(decoy.Rows) != 1 || len(decoy.Rows[0].Cells) == 0 || decoy.Rows[0].Cells[0] != researchTestKey {
		t.Fatalf("decoy rows = %+v", decoy.Rows)
	}
	if accepted := researchKeysTable(t, resp, "Host accepted public keys"); len(accepted.Rows) != 0 {
		t.Fatalf("decoy mention produced host acceptance: %+v", accepted.Rows)
	}
	if overlap := researchKeysTable(t, resp, "Exact role overlap"); len(overlap.Rows) != 0 {
		t.Fatalf("decoy mention produced a role overlap: %+v", overlap.Rows)
	}
	if !strings.Contains(resp.Note, "not a host login") || !strings.Contains(resp.Note, "not configured") {
		t.Fatalf("note loses the evidence caveats: %q", resp.Note)
	}
	body := rec.Body.String()
	if strings.Contains(body, "AAAAC3Nza") || strings.Contains(body, "authorized_keys") {
		t.Fatalf("response leaked key material or the decoy command: %s", body)
	}
}

func TestResearchKeysExactDecoyAndHostOverlapIsReviewOnly(t *testing.T) {
	_, mux, st := researchKeysTestServer(t)
	t.Setenv(keyInventoryEnv, "")
	now := time.Now().UTC()
	seedResearchDecoy(t, st, now.Add(-2*time.Hour))
	seedResearchAccepted(t, st, now.Add(-time.Hour), researchAcceptedLine(now.Add(-time.Hour), researchTestKey))

	rec, resp := getResearchKeys(t, mux, researchKeyTestToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	if accepted := researchKeysTable(t, resp, "Host accepted public keys"); len(accepted.Rows) != 1 {
		t.Fatalf("accepted rows = %+v", accepted.Rows)
	}
	overlap := researchKeysTable(t, resp, "Exact role overlap")
	if len(overlap.Rows) != 1 || len(overlap.Rows[0].Cells) < 2 {
		t.Fatalf("overlap rows = %+v", overlap.Rows)
	}
	cells := overlap.Rows[0].Cells
	if cells[0] != researchTestKey || !strings.Contains(cells[1], "decoy mention") ||
		!strings.Contains(cells[1], "host accepted") || strings.Contains(cells[1], "operator inventory") {
		t.Fatalf("overlap cells = %+v", cells)
	}
	if cells[2] == "" || cells[3] == "" {
		t.Fatalf("overlap omitted observation time: %+v", cells)
	}
	if !strings.Contains(resp.Note, "not a compromise finding") {
		t.Fatalf("note implies a verdict: %q", resp.Note)
	}
	if body := rec.Body.String(); strings.Contains(body, "Accepted publickey for deploy") || strings.Contains(body, "AAAAC3Nza") {
		t.Fatalf("response leaked a raw line or key material: %s", body)
	}
}

func TestResearchKeysHostAcceptanceMatchesOperatorInventory(t *testing.T) {
	_, mux, st := researchKeysTestServer(t)
	writeResearchInventory(t, `[{"fingerprint":"`+researchTestKey+`","label":"deploy@bastion"}]`)
	now := time.Now().UTC()
	seedResearchAccepted(t, st, now.Add(-30*time.Minute), researchAcceptedLine(now.Add(-30*time.Minute), researchTestKey))

	rec, resp := getResearchKeys(t, mux, researchKeyTestToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	if accepted := researchKeysTable(t, resp, "Host accepted public keys"); len(accepted.Rows) != 1 {
		t.Fatalf("accepted rows = %+v", accepted.Rows)
	}
	inventory := researchKeysTable(t, resp, "Operator key inventory")
	if len(inventory.Rows) != 1 || len(inventory.Rows[0].Cells) != 2 || inventory.Rows[0].Cells[1] != "deploy@bastion" {
		t.Fatalf("inventory rows = %+v", inventory.Rows)
	}
	overlap := researchKeysTable(t, resp, "Exact role overlap")
	if len(overlap.Rows) != 1 || len(overlap.Rows[0].Cells) < 5 ||
		!strings.Contains(overlap.Rows[0].Cells[1], "host accepted") ||
		!strings.Contains(overlap.Rows[0].Cells[1], "operator inventory") ||
		overlap.Rows[0].Cells[4] != "deploy@bastion" {
		t.Fatalf("overlap rows = %+v", overlap.Rows)
	}
	if body := rec.Body.String(); strings.Contains(body, "Accepted publickey for deploy") {
		t.Fatalf("response leaked the raw accepted line: %s", body)
	}
}

func TestResearchKeysSpoofedOrIncompleteAcceptedTextStaysUnknown(t *testing.T) {
	_, mux, st := researchKeysTestServer(t)
	t.Setenv(keyInventoryEnv, "")
	now := time.Now().UTC()
	valid := researchAcceptedLine(now.Add(-time.Hour), researchTestKey)
	seedResearchAccepted(t, st, now.Add(-time.Hour), valid+" # injected")
	seedResearchAccepted(t, st, now.Add(-50*time.Minute), strings.Replace(valid, " ssh2: ED25519 "+researchTestKey, " ssh2", 1))
	seedResearchAccepted(t, st, now.Add(-40*time.Minute), `echo '`+valid+`'`)

	rec, resp := getResearchKeys(t, mux, researchKeyTestToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	if accepted := researchKeysTable(t, resp, "Host accepted public keys"); len(accepted.Rows) != 0 {
		t.Fatalf("spoofed accepted text became host evidence: %+v", accepted.Rows)
	}
	if overlap := researchKeysTable(t, resp, "Exact role overlap"); len(overlap.Rows) != 0 {
		t.Fatalf("spoofed accepted text made an overlap: %+v", overlap.Rows)
	}
	if !strings.Contains(resp.Note, "no parseable SHA256 fingerprint") || !strings.Contains(resp.Note, "unknown") {
		t.Fatalf("note does not preserve the unknown state: %q", resp.Note)
	}
	if body := rec.Body.String(); strings.Contains(body, "Accepted publickey for deploy") {
		t.Fatalf("response leaked rejected raw text: %s", body)
	}
}

func TestResearchKeysOldAndMissingEvidenceStaysUnknown(t *testing.T) {
	_, mux, st := researchKeysTestServer(t)
	t.Setenv(keyInventoryEnv, "")
	old := time.Now().UTC().Add(-48 * time.Hour)
	seedResearchAccepted(t, st, old, researchAcceptedLine(old, researchTestKey))

	rec, resp := getResearchKeys(t, mux, researchKeyTestToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	if accepted := researchKeysTable(t, resp, "Host accepted public keys"); len(accepted.Rows) != 0 {
		t.Fatalf("old record appeared in the default window: %+v", accepted.Rows)
	}
	if inventory := researchKeysTable(t, resp, "Operator key inventory"); len(inventory.Rows) != 0 {
		t.Fatalf("missing inventory produced rows: %+v", inventory.Rows)
	}
	if !strings.Contains(resp.Note, "No retained host accepted-publickey records") ||
		!strings.Contains(resp.Note, "unknown rather than negative") ||
		!strings.Contains(resp.Note, "not configured") {
		t.Fatalf("note hides the missing states: %q", resp.Note)
	}
}

func TestResearchKeysInvalidInventoryIsUnknownAndDoesNotLeakPath(t *testing.T) {
	_, mux, _ := researchKeysTestServer(t)
	path := writeResearchInventory(t, `{"not":"a list"}`)

	rec, resp := getResearchKeys(t, mux, researchKeyTestToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	if inventory := researchKeysTable(t, resp, "Operator key inventory"); len(inventory.Rows) != 0 {
		t.Fatalf("invalid inventory produced rows: %+v", inventory.Rows)
	}
	if !strings.Contains(resp.Note, "inventory state is unknown") {
		t.Fatalf("note hides invalid inventory: %q", resp.Note)
	}
	if strings.Contains(rec.Body.String(), path) {
		t.Fatalf("response leaked the inventory path: %s", rec.Body.String())
	}
}

func TestResearchKeysRequiresToken(t *testing.T) {
	_, mux, _ := researchKeysTestServer(t)
	if rec, _ := getResearchKeys(t, mux, ""); rec.Code == http.StatusOK {
		t.Fatalf("tokenless GET = %d, want a refusal", rec.Code)
	}
	if rec, _ := getResearchKeys(t, mux, researchKeyTestToken); rec.Code != http.StatusOK {
		t.Fatalf("authorised GET = %d %s", rec.Code, rec.Body.String())
	}
}

func TestResearchKeyInventoryParserIsStrictAndDeduplicated(t *testing.T) {
	entries, err := parseKeyInventory([]byte(`["` + researchTestKey + `",{"fingerprint":"` + researchTestKey + `","label":"duplicate"},{"fingerprint":"` + researchTestKey2 + `","label":"second"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[1].Label != "second" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, content := range []string{
		`[{"fingerprint":"` + researchTestKey + `","extra":true}]`,
		`[{"fingerprint":"SHA256:abc"}]`,
		`[{"fingerprint":"` + researchTestKey + `"}] trailing`,
		`{"keys":[]}`,
		"[" + strings.TrimSuffix(strings.Repeat(`"`+researchTestKey+`",`, maxKeyInventoryEntries+1), ",") + "]",
	} {
		if _, err := parseKeyInventory([]byte(content)); err == nil {
			t.Errorf("accepted invalid inventory %q", content)
		}
	}
}
