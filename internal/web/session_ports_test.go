package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestSessionPortsConfiguredAndObserved(t *testing.T) {
	var got sessionPortResponse
	got.setCounts(map[int]int{22: 8, 2223: 2, 0: 1}, []int{22, 2022, 8022})
	want := []sessionPortRow{{Port: 22, Sessions: 8, Configured: true}, {Port: 2223, Sessions: 2}, {Port: 0, Sessions: 1}, {Port: 2022, Configured: true}, {Port: 8022, Configured: true}}
	if got.Total != 11 || !slices.Equal(got.Rows, want) {
		t.Fatalf("configured listeners changed observed counts: %+v", got)
	}
}

func TestSessionPortsFirstReadAfterIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, st := hasshTestServer(t)
		s.cowrieUnit = ""
		mux := s.routes()
		read := func(window string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/intel/session-ports?window="+window, nil))
			return w
		}
		check := func(window string, end time.Time, rows ...sessionPortRow) {
			t.Helper()
			w := read(window)
			var got sessionPortResponse
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
				!got.WindowEnd.Equal(end) || got.Total != len(rows) || !slices.Equal(got.Rows, rows) {
				t.Fatalf("%s: %d %s; want sample at %s with rows %v", window, w.Code, w.Body, end, rows)
			}
		}

		initial := time.Now()
		for _, window := range []string{"1h", "24h", "7d", "30d", "90d"} {
			check(window, initial)
		}
		if err := st.InsertEvent(&models.Event{
			TS: initial, Source: models.SourceCowrie, Kind: models.KindConnect,
			ActorID: "cowrie:one", SessionID: "new", SrcIP: "192.0.2.10", Raw: `{"dst_port":2022}`,
		}); err != nil {
			t.Fatal(err)
		}

		// Virtual time: a warm poll stays cheap, but the very first poll at
		// expiry sees the new connection without a second round trip.
		time.Sleep(statsTTL - time.Nanosecond)
		check("24h", initial)
		time.Sleep(time.Nanosecond)
		row := sessionPortRow{Port: 2022, Sessions: 1}
		check("1h", time.Now(), row)
		check("24h", time.Now(), row)
		check("7d", initial)
		time.Sleep(lifetimeStatsTTL - statsTTL)
		for _, window := range []string{"7d", "30d", "90d"} {
			check(window, time.Now(), row)
		}
		time.Sleep(time.Hour)
		check("1h", time.Now()) // The connection aged out while the tab was hidden.
		check("24h", time.Now(), row)

		// An error must reach the widget's refresh-failed state, not look
		// like a successful read of the previous day's data.
		time.Sleep(24 * time.Hour)
		s.bg.stop()
		if w := read("24h"); w.Code != http.StatusInternalServerError {
			t.Fatalf("cancelled refresh served %d %s", w.Code, w.Body)
		}
	})
}

func TestSessionPortsConcurrentReadersShareSnapshot(t *testing.T) {
	s, _ := hasshTestServer(t)
	s.cowrieUnit = ""
	mux := s.routes()
	var wg sync.WaitGroup
	var replies [8]string
	for i := range replies {
		wg.Go(func() {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/intel/session-ports?window=24h", nil))
			if w.Code != http.StatusOK {
				t.Errorf("reader %d: %d %s", i, w.Code, w.Body)
			}
			replies[i] = w.Body.String()
		})
	}
	wg.Wait()
	for _, body := range replies[1:] {
		if body != replies[0] {
			t.Fatalf("concurrent polls got different snapshots: %s vs %s", replies[0], body)
		}
	}
}

func TestSessionPortsWindows(t *testing.T) {
	s, st := hasshTestServer(t)
	s.cowrieUnit = "" // An imported DB, independent of any local Cowrie install.
	mux := s.routes()
	now := time.Now()
	raw := []string{`{"dst_port":8022}`, `{"dst_port":"2022"}`, `{"dst_port":8022}`, `{}`, `{"dst_port":22}`}
	for i, age := range []time.Duration{2 * time.Hour, 3 * time.Hour, 48 * time.Hour, 10 * 24 * time.Hour, 60 * 24 * time.Hour} {
		e := &models.Event{TS: now.Add(-age), Source: models.SourceCowrie, Kind: models.KindConnect, ActorID: "cowrie:one",
			SessionID: "private-session-" + age.String(), SrcIP: "192.0.2.10", Raw: raw[i]}
		if err := st.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		window string
		hours  int
		total  int
		rows   []sessionPortRow
	}{
		{"1h", 1, 0, []sessionPortRow{}},
		{"24h", 24, 2, []sessionPortRow{{Port: 2022, Sessions: 1}, {Port: 8022, Sessions: 1}}},
		{"7d", 168, 3, []sessionPortRow{{Port: 8022, Sessions: 2}, {Port: 2022, Sessions: 1}}},
		{"30d", 720, 4, []sessionPortRow{{Port: 8022, Sessions: 2}, {Port: 0, Sessions: 1}, {Port: 2022, Sessions: 1}}},
		{"90d", 2160, 5, []sessionPortRow{{Port: 8022, Sessions: 2}, {Port: 0, Sessions: 1}, {Port: 22, Sessions: 1}, {Port: 2022, Sessions: 1}}},
		{"", 24, 2, []sessionPortRow{{Port: 2022, Sessions: 1}, {Port: 8022, Sessions: 1}}},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/intel/session-ports?window="+tc.window, nil))
		var got sessionPortResponse
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "private-session") || strings.Contains(w.Body.String(), "192.0.2.10") {
			t.Fatalf("window %s: %d %s", tc.window, w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.WindowHours != tc.hours || got.WindowEnd.Sub(got.WindowStart) != time.Duration(tc.hours)*time.Hour ||
			got.Total != tc.total || got.Rows == nil || !slices.Equal(got.Rows, tc.rows) {
			t.Errorf("window %s: got %+v, want %+v", tc.window, got, tc)
		}
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/intel/session-ports?window=9999d", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("unsupported window returned %d", w.Code)
	}
}
