package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakePinger struct{ err error }

func (f fakePinger) Ping(context.Context) error { return f.err }

func TestHealthzAlwaysOK(t *testing.T) {
	s := New("127.0.0.1:0", nil, slog.Default(), nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("liveness must be 200, got %d", rec.Code)
	}
}

func TestReadyz(t *testing.T) {
	// nil pinger -> ready
	s := New("127.0.0.1:0", nil, slog.Default(), nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil pinger must be ready, got %d", rec.Code)
	}

	// healthy pinger -> ready
	s = New("127.0.0.1:0", fakePinger{}, slog.Default(), nil)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthy pinger must be ready, got %d", rec.Code)
	}

	// broken pinger -> 503 (NFR-10: DB outage is visible, not fatal)
	s = New("127.0.0.1:0", fakePinger{err: errors.New("db down")}, slog.Default(), nil)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("db outage must be 503, got %d", rec.Code)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	s := New("127.0.0.1:0", nil, slog.Default(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "metrics")
	}))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "metrics" {
		t.Fatalf("metrics endpoint broken: %d %q", rec.Code, rec.Body.String())
	}
}

func TestListenAndServeStartsAndStops(t *testing.T) {
	s := New("127.0.0.1:0", nil, slog.Default(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown must be clean: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not shut down")
	}
}
