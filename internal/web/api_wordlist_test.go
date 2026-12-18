package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func TestCredentialWordlistsRequireConfiguredToken(t *testing.T) {
	t.Setenv(settings.KeyDashToken, "")
	st, err := store.Open(filepath.Join(t.TempDir(), "wordlist.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	keys, err := settings.Load(st)
	if err != nil {
		t.Fatal(err)
	}
	const user = "fixture:username"
	const password = "fixture-only-value"
	for i, pass := range []string{password, ""} {
		e := &models.Event{
			TS: time.Now().Add(-time.Duration(i) * time.Minute), Source: models.SourceCowrie,
			Kind: models.KindFailedPass, SrcIP: "192.0.2.8", Username: user, Password: pass, Raw: `{"password":""}`,
		}
		if err := st.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	const token = "fixture-token"
	mux := (&Server{st: st, keys: keys, addr: "127.0.0.1:0"}).routes()
	get := func(format, bearer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/intel/wordlist?kind=combos&window=24h&format="+format, nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, format := range []string{"json", "txt", "quality"} {
		if got := get(format, token); got.Code != http.StatusForbidden || strings.Contains(got.Body.String(), password) {
			t.Errorf("unconfigured %s status = %d", format, got.Code)
		}
	}
	if err := keys.Set(settings.KeyDashToken, token); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "txt", "quality"} {
		if got := get(format, "wrong"); got.Code != http.StatusUnauthorized {
			t.Errorf("unauthorized %s status = %d", format, got.Code)
		}
		w := get(format, token)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("authorized %s status/cache = %d / %q", format, w.Code, w.Header().Get("Cache-Control"))
		}
		switch format {
		case "json":
			var got wordlistResponse
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Total != 1 || len(got.Entries) != 1 ||
				got.Entries[0].Username != user || got.Entries[0].Password != password {
				t.Fatal("structured preview did not preserve the separate fields")
			}
		case "txt":
			if w.Body.String() != user+":"+password+"\n" {
				t.Fatal("TXT did not preserve the existing line contract")
			}
		case "quality":
			var got store.CredentialQuality
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.ExplicitBlankPasswords != 1 || got.AmbiguousTXTPairs != 1 ||
				strings.Contains(w.Body.String(), password) || strings.Contains(w.Body.String(), user) {
				t.Fatal("quality output must contain only aggregate coverage")
			}
		}
	}
}
