package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/config"
)

func TestCanaryWebhookAcceptsOnlyLiteralLoopback(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "127.0.0.1:19092"},
		{[]string{"[::1]:19093"}, "[::1]:19093"},
		{[]string{"127.0.0.2:19093"}, "127.0.0.2:19093"},
		{[]string{":19093"}, ""},
		{[]string{"localhost:19093"}, ""},
		{[]string{"0.0.0.0:19093"}, ""},
		{[]string{"[::]:19093"}, ""},
		{[]string{"192.0.2.1:19093"}, ""},
		{[]string{"127.0.0.1:0"}, ""},
		{[]string{"127.0.0.1:19093", "ignored"}, ""},
	} {
		got, err := canaryWebhookAddress(tc.args)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("canaryWebhookAddress(%q) = %q, %v; want %q", tc.args, got, err, tc.want)
		}
	}
}

func TestCanaryWebhookDisabledAndInvalidSecretDoNotCreateDataDir(t *testing.T) {
	var cfg config.Config
	cfg.DataDir = filepath.Join(t.TempDir(), "not-created")
	env := func(string) string { return "" }
	for _, enable := range []bool{false, true} {
		cfg.Canary.Enabled = enable
		cfg.Canary.Sensor = "Local sensor"
		cfg.Canary.Decoy = "Test runbook"
		if err := runCanaryWebhook(t.Context(), cfg, nil, env, io.Discard); err == nil {
			t.Fatalf("invalid configuration reached serving, enabled=%v", enable)
		}
		if _, err := os.Stat(cfg.DataDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid configuration touched data dir: %v", err)
		}
	}
}

func TestDecoyAIRequiresExplicitOptInAndDedicatedKey(t *testing.T) {
	var cfg config.Config
	cfg.DataDir = filepath.Join(t.TempDir(), "not-created")
	cfg.DecoyAI.Sensor = "Local sensor"
	cfg.DecoyAI.Decoy = "Local AI key"
	for _, tc := range []struct {
		enabled bool
		addr    []string
		key     string
	}{
		{false, nil, ""},
		{true, []string{"0.0.0.0:19093"}, ""},
		{true, nil, "not-a-dedicated-decoy-key"},
	} {
		cfg.DecoyAI.Enabled = tc.enabled
		if err := runDecoyAI(t.Context(), cfg, tc.addr, func(string) string { return tc.key }, io.Discard); err == nil {
			t.Fatal("unsafe configuration reached serving")
		}
		if _, err := os.Stat(cfg.DataDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid configuration touched data dir: %v", err)
		}
	}
	if addr, err := loopbackReceiptAddress(nil, "127.0.0.1:19093", "decoy-ai"); err != nil || addr != "127.0.0.1:19093" {
		t.Fatalf("AI default bind %q error %v", addr, err)
	}
}

func TestCanaryWebhookServerStopsOnCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveCanaryWebhook(ctx, ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
	}()
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook did not shut down")
	}
}
