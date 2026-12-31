package metacore_test

import (
	"context"
	"log/slog"
	"math"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"metacore/internal/config"
	"metacore/internal/metacore"
	"metacore/internal/metacore/pb"
	"metacore/internal/metrics"
)

// Regression tests for the code-review fixes.

func newServiceWith(t *testing.T, fs *fakeStore, cfg *config.Config) *metacore.Service {
	t.Helper()
	return metacore.New(fs, cfg, slog.Default(), metrics.New())
}

// --- Fencing token (FR-6): stale reports from a previous attempt -------

func TestReportTaskFencingRejectsStaleAttempt(t *testing.T) {
	fs := newFakeStore()
	svc := newServiceWith(t, fs, testConfig())
	agentID := register(t, svc, "worker-1")
	ack, _ := svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"})

	// First claim (attempt 1).
	first, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 1})
	if err != nil || first.GetTaskId() != ack.GetTaskId() {
		t.Fatalf("first claim failed: %+v %v", first, err)
	}
	if first.GetAttempt() != 1 {
		t.Fatalf("claim must carry the attempt as fencing token, got %d", first.GetAttempt())
	}

	// Simulate the reaper requeueing after a claim timeout and a SECOND
	// claim by the same agent (attempt 2).
	fs.mu.Lock()
	fs.tasks[ack.GetTaskId()].row.Status = "QUEUED"
	fs.mu.Unlock()
	second, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 1})
	if err != nil || second.GetAttempt() != 2 {
		t.Fatalf("second claim failed: %+v %v", second, err)
	}

	// A late report from attempt 1 must NOT overwrite the live attempt 2.
	_, err = svc.ReportTaskResult(context.Background(), &pb.TaskResult{
		TaskId: ack.GetTaskId(), HttpStatus: 200, Attempt: 1,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("stale fenced report must be FAILED_PRECONDITION, got %v", err)
	}
	row, err := fs.GetTask(context.Background(), ack.GetTaskId())
	if err != nil || row.Status != "RUNNING" {
		t.Fatalf("live execution must be untouched, got %+v %v", row, err)
	}

	// The current attempt's report succeeds.
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{
		TaskId: ack.GetTaskId(), HttpStatus: 200, Attempt: 2,
	}); err != nil {
		t.Fatalf("current attempt report: %v", err)
	}
}

func TestReportTaskLegacyAttemptUnfenced(t *testing.T) {
	// attempt == 0 (legacy client): no fencing — keeps backward
	// compatibility for callers that never round-tripped the token.
	svc := newService(t, newFakeStore())
	agentID := register(t, svc, "worker-1")
	ack, _ := svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"})
	if _, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{
		TaskId: ack.GetTaskId(), HttpStatus: 200,
	}); err != nil {
		t.Fatalf("unfenced report must pass: %v", err)
	}
}

// --- userinfo URLs rejected at the coordinator (CWE-598, NFR-15) -------

func TestValidateTaskURLUserinfoRejected(t *testing.T) {
	svc := newService(t, newFakeStore())
	_, err := svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://user:secret@example.com/api"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("userinfo URL must be INVALID_ARGUMENT, got %v", err)
	}
	// The rejection never echoes the URL (secrets must not leak).
	if err != nil && strings.Contains(err.Error(), "user:secret") {
		t.Fatalf("rejection leaked userinfo: %v", err)
	}
}

// --- read RPCs require an authenticated participant (NFR-3) ------------

func TestParticipantAuthOnReadRPCs(t *testing.T) {
	// Production profile without a client certificate: refused even if the
	// transport were somehow not enforcing mTLS (defense in depth).
	cfgProd := testConfig()
	cfgProd.Profile = ""
	cfgProd.AgentAPIKey = "k"
	svcProd := newServiceWith(t, newFakeStore(), cfgProd)
	if _, err := svcProd.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: uuid.NewString()}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("VerifyState without identity in production must be UNAUTHENTICATED, got %v", err)
	}
	if _, err := svcProd.SearchMemory(context.Background(), &pb.MemoryQuery{Vector: unitVector(768)}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("SearchMemory without identity in production must be UNAUTHENTICATED, got %v", err)
	}

	// Dev profile with a configured API key: key required.
	cfgDev := testConfig()
	cfgDev.AgentAPIKey = "k"
	svcDev := newServiceWith(t, newFakeStore(), cfgDev)
	if _, err := svcDev.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: uuid.NewString()}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("VerifyState without API key must be PERMISSION_DENIED, got %v", err)
	}
	if _, err := svcDev.VerifyState(apiKeyCtx("k"), &pb.VerificationRequest{AgentId: uuid.NewString()}); err != nil {
		t.Errorf("VerifyState with valid key must pass: %v", err)
	}

	// Dev profile without a key: accepted with a warning (documented).
	svcOpen := newService(t, newFakeStore())
	if _, err := svcOpen.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: uuid.NewString()}); err != nil {
		t.Errorf("dev without key must allow participant reads: %v", err)
	}
}

// --- always-normalized writes without mutating the request (FR-3/7) ----

func TestSyncMemoryNormalizesWithoutMutatingRequest(t *testing.T) {
	fs := newFakeStore()
	svc := newServiceWith(t, fs, testConfig())
	agentID := register(t, svc, "worker-1")

	req := &pb.MemoryPayload{
		AgentId: agentID,
		Vector:  scaledVector(768, 5.0),
		Context: "unnormalized input",
	}
	if _, err := svc.SyncMemory(context.Background(), req); err != nil {
		t.Fatalf("SyncMemory: %v", err)
	}

	// The stored vector is unit-length…
	fs.mu.Lock()
	stored := fs.memories[len(fs.memories)-1].vector
	fs.mu.Unlock()
	normSq := 0.0
	for _, v := range stored {
		normSq += float64(v) * float64(v)
	}
	if math.Abs(normSq-1) > 1e-5 {
		t.Fatalf("stored vector must be unit-length, norm^2 = %f", normSq)
	}
	// …and the request message was NOT mutated in place.
	for _, v := range req.GetVector() {
		if v != 5.0 {
			t.Fatal("the request vector must not be mutated by SyncMemory")
		}
	}
}

func scaledVector(dim int, value float32) []float32 {
	v := make([]float32, dim)
	for i := range v {
		v[i] = value
	}
	return v
}
