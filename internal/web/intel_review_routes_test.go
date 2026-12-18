package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/networkshard/shardlure/internal/settings"
)

func TestIntelReviewRoutesAreReadOnly(t *testing.T) {
	s, _ := hasshTestServer(t)
	if err := s.keys.Set(settings.KeyDashToken, "test-review-secret"); err != nil {
		t.Fatal(err)
	}
	mux := s.routes()
	for _, test := range []struct {
		path string
		read int
	}{
		{"/api/intel/campaign/evidence?id=c-0123456789ab", http.StatusNotFound},
		{"/api/intel/reporting-queue", http.StatusOK},
		{"/api/intel/session-ports", http.StatusOK},
	} {
		for _, attempt := range []struct {
			method, token string
			want          int
		}{
			{http.MethodGet, "", http.StatusUnauthorized},
			{http.MethodGet, "test-review-secret", test.read},
			{http.MethodPost, "test-review-secret", http.StatusMethodNotAllowed},
		} {
			r := httptest.NewRequest(attempt.method, test.path, nil)
			if attempt.token != "" {
				r.Header.Set("Authorization", "Bearer "+attempt.token)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != attempt.want {
				t.Errorf("%s %s: got %d, want %d: %s", attempt.method, test.path, w.Code, attempt.want, w.Body.String())
			}
			if w.Code == http.StatusMethodNotAllowed && w.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s returned incorrect Allow header: %q", test.path, w.Header().Get("Allow"))
			}
		}
	}
}
