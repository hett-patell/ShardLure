package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/networkshard/shardlure/internal/canary"
	"github.com/networkshard/shardlure/internal/config"
	"github.com/networkshard/shardlure/internal/decoyai"
	"github.com/networkshard/shardlure/internal/store"
)

const (
	canarySecretEnv = "SHARDLURE_CANARY_WEBHOOK_SECRET"
	canaryTokenEnv  = "SHARDLURE_CANARY_TOKEN_ID"
	decoyAIKeyEnv   = "SHARDLURE_DECOY_AI_KEY"
)

func canaryWebhookAddress(args []string) (string, error) {
	return loopbackReceiptAddress(args, "127.0.0.1:19092", "canary-webhook")
}

func loopbackReceiptAddress(args []string, defaultAddress, command string) (string, error) {
	if len(args) == 0 {
		return defaultAddress, nil
	}
	if len(args) != 1 {
		return "", fmt.Errorf("usage: shardlure %s [%s]", command, defaultAddress)
	}
	addr, err := netip.ParseAddrPort(args[0])
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return "", fmt.Errorf("%s requires a literal loopback IP address and nonzero port", command)
	}
	return addr.String(), nil
}

func runCanaryWebhook(ctx context.Context, cfg config.Config, args []string, getenv func(string) string, out io.Writer) error {
	if !cfg.Canary.Enabled {
		return errors.New("canary webhook disabled; set canary.enabled in operator config")
	}
	addr, err := canaryWebhookAddress(args)
	if err != nil {
		return err
	}
	secret, tokenID := getenv(canarySecretEnv), getenv(canaryTokenEnv)
	kind := cfg.Canary.Kind
	if kind == "" {
		kind = "http"
	}
	record := tokenID != ""
	mode := "validation only; no token ID configured"
	if record {
		mode = "accepting configured canary receipts"
	}
	return runReceiptServer(ctx, cfg, addr, "canary webhook", mode, kind, record, out, func(save saveReceipt) (http.Handler, error) {
		return canary.NewTypedHandler(kind, secret, tokenID, cfg.Canary.Sensor, cfg.Canary.Decoy, save)
	})
}

func runDecoyAI(ctx context.Context, cfg config.Config, args []string, getenv func(string) string, out io.Writer) error {
	if !cfg.DecoyAI.Enabled {
		return errors.New("decoy inference disabled; set decoy_ai.enabled in operator config")
	}
	addr, err := loopbackReceiptAddress(args, "127.0.0.1:19093", "decoy-ai")
	if err != nil {
		return err
	}
	return runReceiptServer(ctx, cfg, addr, "decoy inference", "canned responses only", "decoy_ai", true, out, func(save saveReceipt) (http.Handler, error) {
		return decoyai.NewHandler(getenv(decoyAIKeyEnv), cfg.DecoyAI.Sensor, cfg.DecoyAI.Decoy, save)
	})
}

type saveReceipt func(context.Context, [32]byte, string, string, time.Time, time.Time) error

func runReceiptServer(ctx context.Context, cfg config.Config, addr, name, mode, kind string, record bool, out io.Writer, newHandler func(saveReceipt) (http.Handler, error)) error {
	var st *store.Store
	handler, err := newHandler(func(ctx context.Context, digest [32]byte, sensor, decoy string, at, received time.Time) error {
		if st == nil {
			return errors.New("receipt storage is disabled")
		}
		return st.RecordTypedCanaryHit(ctx, kind, digest, sensor, decoy, at, received)
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A duplicate receiver must not create or migrate the live database.
	// Reserve the socket now, but serve only after any needed store is ready.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	if record {
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return err
		}
		st, err = store.Open(cfg.DBPath())
		if err != nil {
			return err
		}
		defer st.Close()
	}
	fmt.Fprintf(out, "%s listening on %s (%s)\n", name, ln.Addr(), mode)
	return serveCanaryWebhook(ctx, ln, handler)
}

func serveCanaryWebhook(ctx context.Context, ln net.Listener, handler http.Handler) error {
	// Do not inherit the dashboard router, TLS/proxy trust, auth cookies,
	// debug endpoints or access logs. The operator's TLS edge forwards only
	// the receipt endpoint. In-flight handlers must drain before closing SQLite.
	inFlight := make(chan struct{}, 4)
	done := make(chan struct{})
	stopped := make(chan struct{})
	defer close(stopped)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case inFlight <- struct{}{}:
				defer func() { <-inFlight }()
				handler.ServeHTTP(w, r)
			default:
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "receiver busy", http.StatusServiceUnavailable)
			}
		}),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case <-stopped:
			return
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			_ = srv.Close()
		}
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	_ = srv.Close()
	return err
}
