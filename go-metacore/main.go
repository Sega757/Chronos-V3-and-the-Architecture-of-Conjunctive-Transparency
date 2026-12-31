// MetaCore — coordinator of the Chronos V3 Sovereign Agent Swarm.
//
// Wiring: config (secure-by-default, NFR-2) → embedded migrations (FR-10) →
// pgx pool → MetaCore gRPC service (FR-1..FR-7) on the hardened transport →
// health/metrics HTTP (NFR-13/14) → background reaper (FR-5/6/8) → graceful
// shutdown with in-flight drain (NFR-12).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"metacore/internal/background"
	"metacore/internal/config"
	"metacore/internal/health"
	"metacore/internal/metacore"
	"metacore/internal/metrics"
	"metacore/internal/server"
	"metacore/internal/store"
)

const shutdownBudget = 10 * time.Second // NFR-12

func main() {
	probeURL := flag.String("probe", "", "liveness probe mode: perform an HTTP GET against the URL and exit with the result (used by the container HEALTHCHECK)")
	migrateOnly := flag.String("migrate-only", "", "apply embedded database migrations to the DSN and exit")
	flag.Parse()

	if *probeURL != "" {
		if err := probe(*probeURL); err != nil {
			fmt.Fprintf(os.Stderr, "probe %s: %v\n", *probeURL, err)
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	if *migrateOnly != "" {
		if err := store.Migrate(*migrateOnly); err != nil {
			logger.Error("migration failed", "err", err)
			os.Exit(1)
		}
		logger.Info("migrations applied")
		return
	}

	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		// Startup misconfiguration is fatal by design (NFR-2).
		logger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}
	if cfg.DevProfile() && !cfg.TLSEnabled {
		logger.Warn("DEV PROFILE: plaintext gRPC is explicitly enabled — never use outside local development")
	}

	// Migrations are idempotent (double run is a no-op, FR-10).
	if err := store.Migrate(cfg.DBDSN); err != nil {
		logger.Error("database migrations failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DBDSN, cfg.VectorDim)
	if err != nil {
		logger.Error("database unavailable at startup", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	m := metrics.New()
	svc := metacore.New(st, cfg, logger, m)

	grpcSrv, err := server.New(server.Options{
		Config:  cfg,
		Logger:  logger,
		Metrics: m,
		Service: svc,
	})
	if err != nil {
		logger.Error("failed to initialize gRPC server", "err", err)
		os.Exit(1)
	}

	healthSrv := health.New(cfg.HealthAddr, st, logger, m.Handler())
	go func() {
		if err := healthSrv.ListenAndServe(ctx); err != nil {
			logger.Error("health server terminated", "err", err)
		}
	}()

	reaper := background.New(st, cfg, logger, m, svc.PruneLimiters)
	go reaper.Run(ctx)

	serveErr := make(chan error, 1)
	go func() {
		logger.Info("MetaCore active", "bind", cfg.BindAddr, "health", cfg.HealthAddr,
			"tls", cfg.TLSEnabled || cfg.TLSCertPath != "", "profile", cfg.Profile)
		serveErr <- server.Serve(grpcSrv, cfg.BindAddr)
	}()

	select {
	case sig := <-ctx.Done():
		logger.Info("received termination signal, draining in-flight RPC", "signal", sig)
		drainCtx, cancel := context.WithTimeout(context.Background(), shutdownBudget)
		defer cancel()
		go func() {
			<-drainCtx.Done()
			if !errors.Is(drainCtx.Err(), context.Canceled) {
				logger.Warn("graceful shutdown budget exceeded, forcing stop")
				grpcSrv.Stop()
			}
		}()
		grpcSrv.GracefulStop()
		logger.Info("shutdown complete")
	case err := <-serveErr:
		if err != nil {
			logger.Error("gRPC server terminated", "err", err)
			os.Exit(1)
		}
	}
}

// probe performs the container HEALTHCHECK HTTP GET (NFR-23/14).
func probe(url string) error {
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get(url) //nolint:noctx // short-lived probe process
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}
