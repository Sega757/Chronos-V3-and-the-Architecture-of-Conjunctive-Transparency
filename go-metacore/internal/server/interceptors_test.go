package server

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"metacore/internal/metrics"
)

func noopHandler(context.Context, any) (any, error) { return "ok", nil }

var info = &grpc.UnaryServerInfo{FullMethod: "/metacore.MetaCore/Heartbeat"}

func TestRecoveryInterceptorPassesThrough(t *testing.T) {
	resp, err := recoveryInterceptor(slog.Default())(context.Background(), nil, info, noopHandler)
	if err != nil || resp != "ok" {
		t.Fatalf("normal handler must pass through, got %v %v", resp, err)
	}
}

func TestRecoveryInterceptorCatchesPanic(t *testing.T) {
	panicking := func(context.Context, any) (any, error) { panic("boom") }
	_, err := recoveryInterceptor(slog.Default())(context.Background(), nil, info, panicking)
	if status.Code(err) != codes.Internal {
		t.Fatalf("panic must surface as Internal, got %v", err)
	}
}

func TestMetricsInterceptorRecords(t *testing.T) {
	m := metrics.New()
	_, err := metricsInterceptor(m)(context.Background(), nil, info, noopHandler)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = metricsInterceptor(m)(context.Background(), nil,
		&grpc.UnaryServerInfo{FullMethod: "/x"},
		func(context.Context, any) (any, error) {
			return nil, status.Error(codes.NotFound, "nope")
		})

	if c := testutil.ToFloat64(m.RPCRequests.WithLabelValues(info.FullMethod, "OK")); c != 1 {
		t.Fatalf("OK counter = %v, want 1", c)
	}
	if c := testutil.ToFloat64(m.RPCRequests.WithLabelValues("/x", "NotFound")); c != 1 {
		t.Fatalf("NotFound counter = %v, want 1", c)
	}
}

func TestLoggingInterceptorEmits(t *testing.T) {
	// Both success and error paths must run without panic and propagate
	// the result untouched (payloads never enter the logs, NFR-15).
	resp, err := loggingInterceptor(slog.Default())(context.Background(), nil, info, noopHandler)
	if err != nil || resp != "ok" {
		t.Fatalf("unexpected %v %v", resp, err)
	}
	_, err = loggingInterceptor(slog.Default())(context.Background(), nil, info,
		func(context.Context, any) (any, error) { return nil, errors.New("x") })
	if err == nil {
		t.Fatal("errors must propagate")
	}
}
