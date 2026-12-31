// Package health exposes the HTTP health endpoints (NFR-14):
// /healthz (liveness), /readyz (readiness — PostgreSQL ping for MetaCore)
// and /metrics (Prometheus).
package health

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// Pinger reports readiness of a dependency.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Server is the health/metrics HTTP server.
type Server struct {
	addr    string
	pinger  Pinger
	log     *slog.Logger
	handler http.Handler
	http    *http.Server
}

// New builds the health server. The pinger may be nil (always ready).
func New(addr string, pinger Pinger, log *slog.Logger, metricsHandler http.Handler) *Server {
	mux := http.NewServeMux()
	s := &Server{addr: addr, pinger: pinger, log: log}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", s.handleReadyz)
	if metricsHandler != nil {
		mux.Handle("/metrics", metricsHandler)
	}
	s.handler = mux
	return s
}

// Handler returns the routed handler (also used by tests).
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.pinger == nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.pinger.Ping(ctx); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("db unavailable"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready"))
}

// ListenAndServe runs until ctx is cancelled (graceful, NFR-12).
func (s *Server) ListenAndServe(ctx context.Context) error {
	s.http = &http.Server{
		Addr:              s.addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := s.http.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return s.http.Shutdown(shutdownCtx)
	case err := <-errCh:
		return fmt.Errorf("health server failed: %w", err)
	}
}
