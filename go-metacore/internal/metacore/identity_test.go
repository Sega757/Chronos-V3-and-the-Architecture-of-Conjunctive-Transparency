package metacore_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"metacore/internal/metacore"
	"metacore/internal/metacore/pb"
	"metacore/internal/metrics"
)

// apiKeyCtx builds an incoming context carrying the dev API key.
func apiKeyCtx(key string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-metacore-agent-api-key", key))
}

// selfSignedCert issues a throwaway certificate with the given CN — enough
// to exercise identity extraction through a "verified" chain without a
// live TLS handshake.
func selfSignedCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// ctxWithCaller binds a verified client certificate (CN) to the context,
// simulating an mTLS-authenticated peer.
func ctxWithCaller(t *testing.T, cn string) context.Context {
	t.Helper()
	cert := selfSignedCert(t, cn)
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}},
		},
	})
}

// --- mTLS CN binding (NFR-3, closing audit S-2) --------------------------------

func TestMTLSIdentityBinding(t *testing.T) {
	fs := newFakeStore()
	cfg := testConfig()
	cfg.AgentAPIKey = "" // force identity checks onto the certificate path
	svc := metacore.New(fs, cfg, slog.Default(), metrics.New())

	// worker-1's certificate registers itself.
	resp, err := svc.RegisterAgent(ctxWithCaller(t, "worker-1"), &pb.AgentRegistration{Designation: "worker-1"})
	if err != nil {
		t.Fatalf("RegisterAgent with matching CN: %v", err)
	}
	victimID := resp.GetAgentId()

	// Registering a foreign designation is rejected.
	if _, err := svc.RegisterAgent(ctxWithCaller(t, "worker-1"), &pb.AgentRegistration{Designation: "worker-2"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("registering a foreign designation must be PERMISSION_DENIED, got %v", err)
	}

	// worker-2's certificate cannot act as worker-1 (spoofing, audit S-2).
	if _, err := svc.Heartbeat(ctxWithCaller(t, "worker-2"), &pb.HeartbeatRequest{AgentId: victimID}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("spoofed agent_id must be PERMISSION_DENIED, got %v", err)
	}
	// The legitimate caller succeeds.
	if _, err := svc.Heartbeat(ctxWithCaller(t, "worker-1"), &pb.HeartbeatRequest{AgentId: victimID, StateHash: []byte("h")}); err != nil {
		t.Fatalf("legitimate heartbeat failed: %v", err)
	}
	// SyncMemory spoofing is rejected too.
	if _, err := svc.SyncMemory(ctxWithCaller(t, "worker-2"), &pb.MemoryPayload{AgentId: victimID, Vector: unitVector(768)}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("spoofed SyncMemory must be PERMISSION_DENIED, got %v", err)
	}
}

func TestMTLSOperatorBinding(t *testing.T) {
	fs := newFakeStore()
	cfg := testConfig()
	cfg.AgentAPIKey = ""
	svc := metacore.New(fs, cfg, slog.Default(), metrics.New())

	// Production semantics: only the operator CN may enqueue; a worker
	// certificate must be rejected even though it belongs to a valid agent.
	ctxWorker := ctxWithCaller(t, "worker-1")
	if _, err := svc.RegisterAgent(ctxWorker, &pb.AgentRegistration{Designation: "worker-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnqueueTask(ctxWorker, &pb.Task{Url: "https://example.com"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("worker certificate must not enqueue tasks, got %v", err)
	}
	ctxOps := ctxWithCaller(t, "metacore-ops")
	if _, err := svc.EnqueueTask(ctxOps, &pb.Task{Url: "https://example.com"}); err != nil {
		t.Fatalf("operator certificate must enqueue: %v", err)
	}
}
