package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Microck/colab-share/internal/broker"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	authFile := envOrDefault("COLAB_SHARE_AUTH_FILE", "/run/secrets/auth.json")
	guestAddr := envOrDefault("COLAB_SHARE_GUEST_ADDR", ":8787")
	adminAddr := envOrDefault("COLAB_SHARE_ADMIN_ADDR", ":8788")
	brokerSecret := os.Getenv("COLAB_SHARE_BROKER_SECRET")
	adminSecret := os.Getenv("COLAB_SHARE_ADMIN_SECRET")

	authCfg, err := broker.LoadAuthFile(authFile)
	if err != nil {
		log.Fatalf("load auth config: %v", err)
	}

	var expiresAt *time.Time
	if raw := os.Getenv("COLAB_SHARE_EXPIRES_AT"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			log.Fatalf("parse COLAB_SHARE_EXPIRES_AT: %v", err)
		}
		expiresAt = &parsed
	} else if rawTTL := os.Getenv("COLAB_SHARE_TTL_SECONDS"); rawTTL != "" {
		secs, err := strconv.ParseInt(rawTTL, 10, 64)
		if err != nil {
			log.Fatalf("parse COLAB_SHARE_TTL_SECONDS: %v", err)
		}
		if secs > 0 {
			t := time.Now().UTC().Add(time.Duration(secs) * time.Second)
			expiresAt = &t
		}
	}

	var limit float64
	if raw := os.Getenv("COLAB_SHARE_LIMIT"); raw != "" {
		if limit, err = strconv.ParseFloat(raw, 64); err != nil {
			log.Fatalf("parse COLAB_SHARE_LIMIT: %v", err)
		}
	}

	srv, err := broker.New(broker.Config{
		Auth:         *authCfg,
		PolicyPath:   "/var/lib/colab-share/policy.json",
		BrokerSecret: brokerSecret,
		AdminSecret:  adminSecret,
		ExpiresAt:    expiresAt,
		Limit:        limit,
		ColabURL:     os.Getenv("COLAB_SHARE_COLAB_URL"),
	})
	if err != nil {
		log.Fatalf("init broker: %v", err)
	}

	enforceCtx, stopEnforcing := context.WithCancel(context.Background())
	defer stopEnforcing()
	go srv.Enforce(enforceCtx)

	guestHTTP := &http.Server{
		Addr:              guestAddr,
		Handler:           srv.GuestHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      4 * time.Minute, // longer than the slowest allocation
	}
	adminHTTP := &http.Server{
		Addr:              adminAddr,
		Handler:           srv.AdminHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		log.Printf("colab-share broker guest listener on %s", guestAddr)
		if err := guestHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()
	go func() {
		log.Printf("colab-share broker admin listener on %s", adminAddr)
		if err := adminHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received %s, shutting down", sig)
	case err := <-errCh:
		log.Printf("listener error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = guestHTTP.Shutdown(ctx)
	_ = adminHTTP.Shutdown(ctx)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
