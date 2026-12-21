package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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

func receiptStartupConfig(t *testing.T) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(t.TempDir(), "data")
	cfg.Canary.Enabled, cfg.DecoyAI.Enabled = true, true
	cfg.Canary.Sensor, cfg.DecoyAI.Sensor = "Local sensor", "Local sensor"
	cfg.Canary.Decoy, cfg.DecoyAI.Decoy = "Test runbook", "Test inference"
	return cfg
}

func receiptStartupEnv(key string) string {
	switch key {
	case canarySecretEnv:
		return strings.Repeat("ab", 32)
	case canaryTokenEnv:
		return "0123456789abcdefghijklmno"
	case decoyAIKeyEnv:
		return "sl-decoy-" + strings.Repeat("cd", 32)
	default:
		return ""
	}
}

func receiptTestPort(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

type stopOnReceiptStartup struct{ cancel context.CancelFunc }

func (s stopOnReceiptStartup) Write(p []byte) (int, error) {
	s.cancel()
	return len(p), nil
}

func TestValidationOnlyCanaryStartupDoesNotTouchStorage(t *testing.T) {
	for _, state := range []string{"missing", "existing"} {
		t.Run(state, func(t *testing.T) {
			cfg := receiptStartupConfig(t)
			const marker = "inert operator file, not a SQLite database"
			if state == "existing" {
				if err := os.Mkdir(cfg.DataDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfg.DBPath(), []byte(marker), 0o400); err != nil {
					t.Fatal(err)
				}
			}
			env := func(key string) string {
				if key == canaryTokenEnv {
					return ""
				}
				return receiptStartupEnv(key)
			}
			ln := receiptTestPort(t)
			addr := ln.Addr().String()
			ln.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := runCanaryWebhook(ctx, cfg, []string{addr}, env, stopOnReceiptStartup{cancel}); err != nil {
				t.Fatalf("validation-only receiver failed to start: %v", err)
			}
			if ctx.Err() != context.Canceled {
				t.Fatal("receiver did not announce readiness")
			}
			if state == "missing" {
				if _, err := os.Lstat(cfg.DataDir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("validation-only receiver created its data directory: %v", err)
				}
				return
			}
			b, err := os.ReadFile(cfg.DBPath())
			if err != nil || string(b) != marker {
				t.Fatalf("existing file was not preserved: %v", err)
			}
			entries, err := os.ReadDir(cfg.DataDir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("unexpected sidecar in the data directory: %v, %v", entries, err)
			}
		})
	}
}

func TestRecordingReceiversReservePortBeforeOpeningStore(t *testing.T) {
	occupied := receiptTestPort(t)
	defer occupied.Close()
	for _, tc := range []struct {
		name string
		run  func(context.Context, config.Config, []string, func(string) string, io.Writer) error
	}{{"canary", runCanaryWebhook}, {"mock-inference", runDecoyAI}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := receiptStartupConfig(t)
			err := tc.run(t.Context(), cfg, []string{occupied.Addr().String()}, receiptStartupEnv, io.Discard)
			var bindErr *net.OpError
			if !errors.As(err, &bindErr) || bindErr.Op != "listen" {
				t.Fatalf("expected a listen error, got %v", err)
			}
			if _, err := os.Lstat(cfg.DataDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("busy receiver created its data directory: %v", err)
			}
		})
	}
}

func TestReceiverReleasesPortWhenStoreCannotOpen(t *testing.T) {
	cfg := receiptStartupConfig(t)
	if err := os.MkdirAll(cfg.DBPath(), 0o700); err != nil { // directory, not a database
		t.Fatal(err)
	}
	ln := receiptTestPort(t)
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := runCanaryWebhook(ctx, cfg, []string{addr}, receiptStartupEnv, stopOnReceiptStartup{cancel})
	var bindErr *net.OpError
	if err == nil || errors.As(err, &bindErr) {
		t.Fatalf("expected a storage error after binding, got %v", err)
	}
	rebound, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("receiver retained port after failed startup: %v", err)
	}
	rebound.Close()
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
