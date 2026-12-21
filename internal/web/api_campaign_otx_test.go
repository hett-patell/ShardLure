//go:build linux

package web

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/intel/otx"
	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

const otxTestCampaign = "/api/intel/campaign/otx"
const otxTestID = "c-0123456789ab"
const otxTestPulseID = "6b0fb39f6ad3de25dde3d5ec"

type testOTXPublisher struct {
	find   func(context.Context, string) (string, error)
	create func(context.Context, otx.Pulse) (string, error)
}

func (p testOTXPublisher) Find(ctx context.Context, name string) (string, error) {
	return p.find(ctx, name)
}

func (p testOTXPublisher) Create(ctx context.Context, pulse otx.Pulse) (string, error) {
	return p.create(ctx, pulse)
}

func otxTestSeed(t *testing.T) (*Server, *http.ServeMux, string) {
	t.Helper()
	s, mux := campaignServer(t)
	if err := s.keys.Set(settings.KeyOTX, "not-a-real-api-key"); err != nil {
		t.Fatal(err)
	}
	s.evidenceDir = t.TempDir()
	dir := filepath.Join(s.evidenceDir, "quarantine")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 11, 6, 30, 0, 0, time.UTC)
	// A downloaded script and a correctly hashed text document from the same
	// session: only the archived script is eligible for the Pulse.
	actor, session := "cowrie:private-campaign-member", "private-session-id"
	members := []map[string]string{}
	const delivery = "http://8.8.4.4/snype.sh"
	for _, test := range []struct{ url, body string }{
		{delivery, "#!/bin/sh\n# inert shell script fixture\n" + strings.Repeat("# test evidence\n", 5)},
		{"http://8.8.4.4/readme.txt", strings.Repeat("This is benign text, not a payload.\n", 5)},
		{"http://8.8.4.4/private.sh?token=secret-url-token", "#!/bin/sh\n" + strings.Repeat("# sensitive URL must be omitted\n", 5)},
	} {
		sha := fmt.Sprintf("%x", sha256.Sum256([]byte(test.body)))
		path := filepath.Join(dir, sha)
		if err := os.WriteFile(path, []byte(test.body), 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]string{"eventid": "cowrie.session.file_download", "url": test.url, "shasum": sha})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.st.InsertEvent(&models.Event{TS: at, Source: models.SourceCowrie, Kind: models.KindFileDown,
			SrcIP: "1.1.1.1", ActorID: actor, SessionID: session, Command: test.url, SHA256: sha,
			Filename: "private-filename", Raw: string(raw), Password: "captured-password"}); err != nil {
			t.Fatal(err)
		}
		if err := s.st.RecordArtifact(store.Artifact{TS: at, LastSuccessfulFetchAt: at.Add(time.Second), URL: test.url,
			Origin: "quarantine_fetch", Status: "fetched", SHA256: sha, LocalPath: path, SizeBytes: int64(len(test.body))}); err != nil {
			t.Fatal(err)
		}
		members = append(members, map[string]string{"Kind": "payload", "Value": sha})
	}
	ctx := context.Background()
	if _, err := s.st.RecordCampaignEvidence(ctx, 1000); err != nil {
		t.Fatal(err)
	}
	reasons, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.st.SaveGrouping(ctx, []store.CampaignRow{{ID: otxTestID, Name: "private campaign title",
		Notes: "private campaign notes", FirstSeen: at, LastSeen: at, Actors: 1,
		Members: []store.CampaignMemberRow{{ActorID: actor, Sessions: 1, Reasons: string(reasons)}}}}, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	return s, mux, delivery
}

func otxRequest(t *testing.T, mux *http.ServeMux, method, route, input string, want int) campaignOTXResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, operatorTestRequest(httptest.NewRequest(method, route+"?id="+otxTestID, strings.NewReader(input))))
	if rec.Code != want {
		t.Fatalf("%s %s: got %d want %d: %s", method, route, rec.Code, want, rec.Body.String())
	}
	var out campaignOTXResponse
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestCampaignOTXReviewedPublicationAndLateRecovery(t *testing.T) {
	s, mux, delivery := otxTestSeed(t)
	var lookups, creates atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var result atomic.Bool
	s.newOTXClient = func(key string) otxPublisher {
		if key != "not-a-real-api-key" {
			t.Error("did not use the configured key")
		}
		return testOTXPublisher{find: func(_ context.Context, title string) (string, error) {
			lookups.Add(1)
			if result.Load() {
				return otxTestPulseID, nil
			}
			return "", nil
		}, create: func(_ context.Context, pulse otx.Pulse) (string, error) {
			if creates.Add(1) != 1 {
				t.Error("duplicate public write")
				return "", context.DeadlineExceeded
			}
			if len(pulse.Indicators) != 2 || !pulse.Public {
				t.Errorf("submitted incorrect Pulse: %#v", pulse)
			}
			close(entered)
			<-release
			return "", context.DeadlineExceeded
		}}
	}
	preview := otxRequest(t, mux, http.MethodGet, otxTestCampaign, "", http.StatusOK)
	if preview.State != "ready" || preview.Pulse == nil || len(preview.Pulse.Indicators) != 2 || !preview.Pulse.Public {
		t.Fatalf("wrong reviewed preview: %+v", preview)
	}
	encoded, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"private-", "private campaign", "captured-password", "1.1.1.1", "secret-url-token", "readme.txt", "not-a-real-api-key"} {
		if strings.Contains(string(encoded), leak) {
			t.Errorf("preview exposed %q", leak)
		}
	}
	if !strings.Contains(string(encoded), delivery) || !strings.Contains(string(encoded), `"is_active":false`) {
		t.Fatalf("missing declared historical URL: %s", encoded)
	}
	url := otxTestCampaign + "/submit"
	otxRequest(t, mux, http.MethodPost, url, `{"digest":"`+preview.Digest+`","public":false}`, http.StatusBadRequest)
	otxRequest(t, mux, http.MethodPost, url, `{"digest":"`+strings.Repeat("0", 64)+`","public":true}`, http.StatusConflict)
	if lookups.Load() != 0 || creates.Load() != 0 {
		t.Fatal("preview, omitted consent or stale digest contacted OTX")
	}
	approval := `{"digest":"` + preview.Digest + `","public":true}`
	completed := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, operatorTestRequest(httptest.NewRequest(http.MethodPost, url+"?id="+otxTestID, strings.NewReader(approval))))
		completed <- rec
	}()
	select {
	case <-entered:
	case rec := <-completed:
		t.Fatalf("submission did not reach provider: %d %s", rec.Code, rec.Body.String())
	case <-time.After(2 * time.Second):
		t.Fatal("submission never reached provider")
	}
	during := otxRequest(t, mux, http.MethodPost, url, approval, http.StatusConflict)
	close(release)
	if during.State != "pending" {
		t.Fatalf("second concurrent request: %+v", during)
	}
	if rec := <-completed; rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"state":"pending"`) {
		t.Fatalf("ambiguous timeout: %d %s", rec.Code, rec.Body.String())
	}
	if p := otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/reconcile", "", http.StatusAccepted); p.State != "pending" {
		t.Fatalf("absence must not release an ambiguous claim: %+v", p)
	}
	result.Store(true)
	out := otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/reconcile", "", http.StatusOK)
	want := "https://otx.alienvault.com/pulse/" + otxTestPulseID
	if out.State != "published" || out.URL != want {
		t.Fatalf("late receipt: %+v", out)
	}
	if repeated := otxRequest(t, mux, http.MethodGet, otxTestCampaign, "", http.StatusOK); repeated.URL != want || creates.Load() != 1 {
		t.Fatalf("receipt not persisted or a duplicate write: %+v / %d", repeated, creates.Load())
	}
}

func TestCampaignOTXDefiniteRejectionReleasesReservation(t *testing.T) {
	s, mux, _ := otxTestSeed(t)
	attempts := 0
	s.newOTXClient = func(_ string) otxPublisher {
		return testOTXPublisher{find: func(context.Context, string) (string, error) { return "", nil },
			create: func(context.Context, otx.Pulse) (string, error) {
				attempts++
				if attempts == 1 {
					return "", otx.ErrRejected
				}
				return otxTestPulseID, nil
			}}
	}
	preview := otxRequest(t, mux, http.MethodGet, otxTestCampaign, "", http.StatusOK)
	approval := `{"digest":"` + preview.Digest + `","public":true}`
	out := otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/submit", approval, http.StatusBadGateway)
	if out.State != "unavailable" {
		t.Fatalf("definite rejection: %+v", out)
	}
	preview = otxRequest(t, mux, http.MethodGet, otxTestCampaign, "", http.StatusOK)
	if preview.State != "ready" {
		t.Fatalf("definite rejection left a reservation: %+v", preview)
	}
	out = otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/submit", `{"digest":"`+preview.Digest+`","public":true}`, http.StatusOK)
	if out.State != "published" || attempts != 2 {
		t.Fatalf("approval after definite rejection: %+v, %d attempts", out, attempts)
	}
}

func TestCampaignOTXEditedReviewPublishesExactTextAndRecoversByPublicTitle(t *testing.T) {
	s, mux, _ := otxTestSeed(t)
	const customTitle = "SSH campaign: reviewed archive captures"
	draft := otx.Draft{Name: customTitle, Description: "Saw distinct files.\nHistorical observations only.", Tags: []string{"ssh", "archive"}}
	lookup, create := 0, 0
	collision := true
	var sent otx.Pulse
	s.newOTXClient = func(string) otxPublisher {
		return testOTXPublisher{
			find: func(_ context.Context, title string) (string, error) {
				lookup++
				if title != customTitle {
					t.Fatalf("lookup used %q, not the edited title", title)
				}
				if collision || lookup == 3 {
					return otxTestPulseID, nil
				}
				return "", nil
			},
			create: func(_ context.Context, pulse otx.Pulse) (string, error) {
				create++
				sent = pulse
				return "", context.DeadlineExceeded
			},
		}
	}
	base := otxRequest(t, mux, http.MethodGet, otxTestCampaign, "", http.StatusOK)
	reviewPath, submitPath := otxTestCampaign+"/review", otxTestCampaign+"/submit"
	otxRequest(t, mux, http.MethodGet, reviewPath, "", http.StatusMethodNotAllowed)
	otxRequest(t, mux, http.MethodPost, reviewPath, `{"digest":"`+base.Digest+`","draft":{"indicators":[]}}`, http.StatusBadRequest)
	invalid := []otx.Draft{draft, draft, draft, draft, draft}
	invalid[0].Name = `break "OTX" lookup`
	invalid[1].Name = strings.Repeat("é", 33)
	invalid[2].Description = strings.Repeat("a", 1025)
	invalid[3].Tags = []string{"SSH", "ssh"}
	invalid[4].Tags = make([]string, 13)
	for _, d := range invalid {
		otxRequest(t, mux, http.MethodPost, reviewPath, testOTXReviewBody(t, base.Digest, d, false), http.StatusUnprocessableEntity)
	}
	unchanged := otx.Draft{Name: base.Pulse.Name, Description: base.Pulse.Description, Tags: base.Pulse.Tags}
	if same := otxRequest(t, mux, http.MethodPost, reviewPath, testOTXReviewBody(t, base.Digest, unchanged, false), http.StatusOK); same.Digest != base.Digest {
		t.Fatalf("unchanged review changed digest: %+v", same)
	}
	out := otxRequest(t, mux, http.MethodPost, reviewPath, testOTXReviewBody(t, base.Digest, draft, false), http.StatusOK)
	if out.Digest == base.Digest || out.Pulse == nil {
		t.Fatalf("edited review did not bind the changes: %+v", out)
	}
	want := *base.Pulse
	want.Name, want.Description, want.Tags = draft.Name, draft.Description, draft.Tags
	if !reflect.DeepEqual(*out.Pulse, want) {
		t.Fatalf("reviewed %+v, want %+v", *out.Pulse, want)
	}
	altered := draft
	altered.Tags = nil
	otxRequest(t, mux, http.MethodPost, submitPath, testOTXReviewBody(t, out.Digest, altered, true), http.StatusConflict)
	otxRequest(t, mux, http.MethodPost, submitPath, testOTXReviewBody(t, out.Digest, draft, false), http.StatusBadRequest)
	if lookup != 0 || create != 0 {
		t.Fatal("review or invalid approval contacted OTX")
	}
	submit := testOTXReviewBody(t, out.Digest, draft, true)
	otxRequest(t, mux, http.MethodPost, submitPath, submit, http.StatusConflict)
	collision = false
	pending := otxRequest(t, mux, http.MethodPost, submitPath, submit, http.StatusAccepted)
	if pending.State != "pending" || !reflect.DeepEqual(sent, want) || create != 1 {
		t.Fatalf("provider received %+v, want %+v; pending=%+v, calls=%d", sent, want, pending, create)
	}
	otxRequest(t, mux, http.MethodPost, submitPath, submit, http.StatusConflict)
	got := otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/reconcile", "", http.StatusOK)
	if got.State != "published" || !strings.HasSuffix(got.URL, otxTestPulseID) || lookup != 3 || create != 1 {
		t.Fatalf("edited Pulse did not reconcile: %+v; lookups=%d creates=%d", got, lookup, create)
	}
}

func testOTXReviewBody(t *testing.T, digest string, d otx.Draft, public bool) string {
	t.Helper()
	p, err := json.Marshal(struct {
		campaignOTXReview
		Public bool `json:"public,omitempty"`
	}{campaignOTXReview{Digest: digest, Draft: &d}, public})
	if err != nil {
		t.Fatal(err)
	}
	return string(p)
}

func TestCampaignOTXChangedArchiveCannotBeApproved(t *testing.T) {
	s, mux, _ := otxTestSeed(t)
	s.newOTXClient = func(string) otxPublisher {
		t.Fatal("stale, cross-site or unauthenticated review contacted OTX")
		return nil
	}
	preview := otxRequest(t, mux, http.MethodGet, otxTestCampaign, "", http.StatusOK)
	if preview.Pulse == nil {
		t.Fatal("missing preview")
	}
	draft := otx.Draft{Name: "Edited title", Description: "Verified archive capture."}
	review := otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/review", testOTXReviewBody(t, preview.Digest, draft, false), http.StatusOK)
	for _, indicator := range preview.Pulse.Indicators {
		if indicator.Type == "FileHash-SHA256" {
			p := filepath.Join(s.evidenceDir, "quarantine", indicator.Indicator)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			// Keep the shebang and byte count: neither a file-type nor a
			// metadata check is enough to detect replacement bytes.
			b[len(b)-2] ^= 1
			if err := os.WriteFile(p, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	body := testOTXReviewBody(t, review.Digest, draft, true)
	got := otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/submit", body, http.StatusConflict)
	if got.Pulse != nil || got.State != "unavailable" {
		t.Fatalf("changed evidence retained approval: %+v", got)
	}
	base := otxTestCampaign + "/submit?id=" + otxTestID
	bad := httptest.NewRequest(http.MethodPost, base, strings.NewReader(body))
	bad.Header.Set("Sec-Fetch-Site", "cross-site")
	bad.AddCookie(&http.Cookie{Name: "shardlure_session", Value: s.dashboardSessionValue(operatorTestToken)})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, bad)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST = %d", w.Code)
	}
	if err := s.keys.Set(settings.KeyDashToken, "dashboard-secret"); err != nil {
		t.Fatal(err)
	}
	otxRequest(t, mux, http.MethodGet, otxTestCampaign, "", http.StatusUnauthorized)
	otxRequest(t, mux, http.MethodPost, otxTestCampaign+"/reconcile", "", http.StatusUnauthorized)
}
