package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/canary"
	"github.com/networkshard/shardlure/internal/config"
	"github.com/networkshard/shardlure/internal/decoyai"
	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/internal/web"
)

func TestCanaryWebhookToAuthenticatedDashboard(t *testing.T) {
	const widgetKey = "synthetic-display-credential"
	const tokenID = "0123456789abcdefghijklmno"
	const decoy = "Operations Runbook"
	const sensor = "SSH Lab"
	t.Setenv("SHARDLURE_DASH_TOKEN", widgetKey)

	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.GeoIP.Enabled = false
	cfg.Canary.Enabled = true

	read, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	write, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer write.Close()

	keys, err := settings.Load(read)
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("ab", 32)
	receiver, err := canary.NewHandler(secret, tokenID, sensor, decoy, write.RecordCanaryHit)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	receiverDone := make(chan error, 1)
	webDone := make(chan error, 1)
	dashboardAddr := make(chan string, 1)
	options := webOptions(cfg)
	options.OnListening = func(addr net.Addr) { dashboardAddr <- addr.String() }
	go func() { receiverDone <- serveCanaryWebhook(ctx, ln, receiver) }()
	dashboard := web.New(read, keys, "127.0.0.1:0", options)
	go func() { webDone <- dashboard.RunContext(ctx) }()
	defer func() {
		cancel()
		for _, done := range []chan error{receiverDone, webDone} {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(runtimeJoinBound):
				t.Error("server did not stop")
			}
		}
	}()
	var webURL string
	select {
	case addr := <-dashboardAddr:
		webURL = "http://" + addr
	case <-time.After(runtimeJoinBound):
		t.Fatal("dashboard did not listen")
	}

	client := &http.Client{Transport: &http.Transport{}, Timeout: 4 * time.Second}
	defer client.CloseIdleConnections()
	timeOfHit := time.Now().UTC().Truncate(time.Second)
	post := func(id string) {
		t.Helper()
		body, err := json.Marshal(map[string]string{
			"channel": "HTTP", "token_type": "web", "token": id,
			"time":   timeOfHit.Format("2006-01-02 15:04:05 (UTC)"),
			"src_ip": "192.0.2.1", "memo": "provider-only detail",
			"manage_url": "https://example.invalid/manage",
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := client.Post("http://"+ln.Addr().String()+"/canary/"+secret, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal("loopback receipt could not be delivered")
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("receiver returned %d", r.StatusCode)
		}
	}
	post("a+test+token")
	post(tokenID)
	post(tokenID)

	get := func(auth bool) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, webURL+"/api/canaries", nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth {
			req.Header.Set("Authorization", "Bearer "+widgetKey)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		return r.StatusCode, payload
	}
	if code, payload := get(false); code == http.StatusOK || bytes.Contains(payload, []byte(decoy)) {
		t.Fatalf("dashboard disclosed receipts without auth, status=%d", code)
	}
	code, payload := get(true)
	for _, private := range []string{tokenID, secret, "192.0.2.1", "provider-only detail", "manage_url", "example.invalid"} {
		if bytes.Contains(payload, []byte(private)) {
			t.Fatal("provider-only data leaked into projection")
		}
	}
	var response struct{ Hits []store.CanaryHit }
	if code != http.StatusOK || json.Unmarshal(payload, &response) != nil || len(response.Hits) != 1 {
		t.Fatalf("dashboard status %d, want one authenticated receipt", code)
	}
	hit := response.Hits[0]
	if hit.Kind != "http" || hit.Sensor != sensor || hit.Decoy != decoy || !hit.TriggeredAt.Equal(timeOfHit) || hit.ReceivedAt.Before(timeOfHit) {
		t.Fatal("incorrect receipt fields")
	}
	if events, err := read.EventCount(); err != nil || events != 0 {
		t.Fatalf("canary changed SSH telemetry: %d, %v", events, err)
	}
}

func TestTypedDecoysShareReceiptStoreWithoutSSHEvents(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const sensor, decoy = "Lab sensor", "Test decoy"
	const token = "0123456789abcdefghijklmno"
	secret := strings.Repeat("be", 32)
	post := func(h http.Handler, path, bearer, payload string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
	}
	record := func(kind string) saveReceipt {
		return func(ctx context.Context, digest [32]byte, sensor, decoy string, at, received time.Time) error {
			return st.RecordTypedCanaryHit(ctx, kind, digest, sensor, decoy, at, received)
		}
	}
	for _, tc := range []struct{ kind, wire, channel string }{
		{"dns", "dns", "DNS"}, {"mcp", "mcp", "HTTP"}, {"credit_card", "credit_card_v2", "HTTP"},
	} {
		h, err := canary.NewTypedHandler(tc.kind, secret, token, sensor, decoy, record(tc.kind))
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(map[string]any{
			"channel": tc.channel, "token_type": tc.wire, "token": token,
			"time":            time.Now().UTC().Format("2006-01-02 15:04:05 (UTC)"),
			"additional_data": map[string]string{"note": "fixture-only detail"},
		})
		if err != nil {
			t.Fatal(err)
		}
		post(h, "/canary/"+secret, "", string(encoded), http.StatusOK)
		post(h, "/canary/"+secret, "", string(encoded), http.StatusOK)
	}
	key := "sl-decoy-" + strings.Repeat("cd", 32)
	ai, err := decoyai.NewHandler(key, sensor, decoy, record("decoy_ai"))
	if err != nil {
		t.Fatal(err)
	}
	const prompt = `{"messages":[{"role":"user","content":"fixture-only text"}]}`
	post(ai, "/v1/chat/completions", "sl-decoy-"+strings.Repeat("dc", 32), prompt, http.StatusUnauthorized)
	post(ai, "/v1/chat/completions", key, prompt, http.StatusOK)
	hits, err := st.RecentCanaryHits(t.Context(), 20)
	if err != nil || len(hits) != 4 {
		t.Fatalf("expected four typed receipts, got %d, %v", len(hits), err)
	}
	kinds := map[string]bool{}
	for _, h := range hits {
		kinds[h.Kind] = true
		if h.Sensor != sensor || h.Decoy != decoy {
			t.Fatal("provider or submitted fields leaked into receipt labels")
		}
	}
	if !kinds["dns"] || !kinds["mcp"] || !kinds["credit_card"] || !kinds["decoy_ai"] {
		t.Fatal("missing alert kind")
	}
	if events, err := st.EventCount(); err != nil || events != 0 {
		t.Fatalf("decoys changed SSH telemetry: %d, %v", events, err)
	}
}
