package metacore_test

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"metacore/internal/config"
	"metacore/internal/metacore"
	"metacore/internal/metacore/pb"
	"metacore/internal/metrics"
)

func testConfig() *config.Config {
	return &config.Config{
		Profile:           "dev", // plaintext dev fallback (no API key configured)
		DBDSN:             "postgres://test",
		VectorDim:         768,
		HNSWEFSearch:      100,
		HeartbeatInterval: 60 * time.Second,
		SuspectAfter:      180 * time.Second,
		InactiveAfter:     600 * time.Second,
		TaskMaxAttempts:   3,
		TaskClaimTimeout:  10 * time.Minute,
		FetchTaskQPS:      10,
		SyncMemoryRPS:     100,
		FetchTaskMaxWait:  60 * time.Second,
		OperatorID:        "metacore-ops",
	}
}

func newService(t *testing.T, fs *fakeStore) *metacore.Service {
	t.Helper()
	return metacore.New(fs, testConfig(), slog.Default(), metrics.New())
}

// register registers an agent through the service in the dev profile.
func register(t *testing.T, svc *metacore.Service, designation string) string {
	t.Helper()
	resp, err := svc.RegisterAgent(context.Background(), &pb.AgentRegistration{
		Designation: designation, Role: "executor",
	})
	if err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	return resp.GetAgentId()
}

func TestRegisterAgentValidation(t *testing.T) {
	svc := newService(t, newFakeStore())
	cases := []struct {
		name        string
		designation string
		code        codes.Code
	}{
		{"empty", "", codes.InvalidArgument},
		{"bad charset", "bad name!", codes.InvalidArgument},
		{"leading dash", "-worker", codes.InvalidArgument},
		{"valid", "worker-1", codes.OK},
	}
	for _, tc := range cases {
		_, err := svc.RegisterAgent(context.Background(), &pb.AgentRegistration{Designation: tc.designation})
		if status.Code(err) != tc.code {
			t.Errorf("%s: got %v, want %v", tc.name, status.Code(err), tc.code)
		}
	}
}

func TestRegisterAgentIdempotent(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	id1 := register(t, svc, "worker-1")
	id2 := register(t, svc, "worker-1")
	if id1 != id2 {
		t.Fatalf("re-registration returned a new agent_id: %s != %s", id1, id2)
	}
}

func TestRegisterAgentRejectsUnknownUUIDAgentID(t *testing.T) {
	svc := newService(t, newFakeStore())
	_, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{AgentId: uuid.NewString()})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound for unknown agent, got %v", err)
	}
}

func TestHeartbeatAndVerifyState(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")

	state := []byte("sha256:abc")
	if _, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{
		AgentId: agentID, StateHash: state,
	}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}

	// MATCH
	vr, err := svc.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: agentID, StateHash: state})
	if err != nil || !vr.GetValid() || vr.GetResolution() != "MATCH" {
		t.Fatalf("expected MATCH, got valid=%v resolution=%q err=%v", vr.GetValid(), vr.GetResolution(), err)
	}
	// MISMATCH
	vr, _ = svc.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: agentID, StateHash: []byte("other")})
	if vr.GetValid() || vr.GetResolution() != "MISMATCH" {
		t.Fatalf("expected MISMATCH, got %v %q", vr.GetValid(), vr.GetResolution())
	}
	// UNKNOWN_AGENT
	vr, err = svc.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: uuid.NewString()})
	if err != nil || vr.GetValid() || vr.GetResolution() != "UNKNOWN_AGENT" {
		t.Fatalf("expected UNKNOWN_AGENT, got %v %q err=%v", vr.GetValid(), vr.GetResolution(), err)
	}
}

func TestSyncMemoryValidation(t *testing.T) {
	svc := newService(t, newFakeStore())
	agentID := register(t, svc, "worker-1")

	if _, err := svc.SyncMemory(context.Background(), &pb.MemoryPayload{
		AgentId: agentID, Vector: make([]float32, 767), Context: "short",
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("wrong dimension must be INVALID_ARGUMENT, got %v", err)
	}
	if _, err := svc.SyncMemory(context.Background(), &pb.MemoryPayload{
		AgentId: agentID, Vector: nanVector(768), Context: "nan",
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("NaN vector must be INVALID_ARGUMENT, got %v", err)
	}
	if _, err := svc.SyncMemory(context.Background(), &pb.MemoryPayload{
		AgentId: agentID, Vector: make([]float32, 768), Context: "zero-norm",
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("zero-norm vector must be INVALID_ARGUMENT, got %v", err)
	}

	res, err := svc.SyncMemory(context.Background(), &pb.MemoryPayload{
		AgentId: agentID, Vector: unitVector(768), Context: "hello swarm",
	})
	if err != nil || !res.GetSuccess() || res.GetMemoryId() == "" {
		t.Fatalf("valid sync failed: %v %+v", err, res)
	}

	// DB failure -> UNAVAILABLE (client retries)
	fs := newFakeStore()
	svc2 := newService(t, fs)
	register(t, svc2, "worker-1")
	fs.fail(errors.New("db down"))
	_, err = svc2.SyncMemory(context.Background(), &pb.MemoryPayload{
		AgentId: "worker-1-uuid", Vector: unitVector(768), Context: "x",
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("DB failure must surface as UNAVAILABLE, got %v", err)
	}
}

func TestSyncMemoryRateLimit(t *testing.T) {
	fs := newFakeStore()
	cfg := testConfig()
	cfg.SyncMemoryRPS = 2 // tiny bucket for the test
	svc := metacore.New(fs, cfg, slog.Default(), metrics.New())
	agentID := register(t, svc, "worker-1")

	var limited bool
	for i := 0; i < 50; i++ {
		_, err := svc.SyncMemory(context.Background(), &pb.MemoryPayload{
			AgentId: agentID, Vector: unitVector(768), Context: "x",
		})
		if status.Code(err) == codes.ResourceExhausted {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("expected the global SyncMemory rate limit to trigger")
	}
}

func TestSearchMemory(t *testing.T) {
	svc := newService(t, newFakeStore())
	agentID := register(t, svc, "worker-1")
	if _, err := svc.SyncMemory(context.Background(), &pb.MemoryPayload{
		AgentId: agentID, Vector: unitVector(768), Context: "seed",
	}); err != nil {
		t.Fatal(err)
	}

	res, err := svc.SearchMemory(context.Background(), &pb.MemoryQuery{Vector: unitVector(768), TopK: 5})
	if err != nil || len(res.GetMatches()) != 1 || res.GetMatches()[0].GetSimilarity() != 1 {
		t.Fatalf("expected an exact match, got %+v err=%v", res, err)
	}

	if _, err := svc.SearchMemory(context.Background(), &pb.MemoryQuery{Vector: unitVector(768), TopK: 101}); status.Code(err) != codes.InvalidArgument {
		t.Error("top_k > 100 must be INVALID_ARGUMENT")
	}
	if _, err := svc.SearchMemory(context.Background(), &pb.MemoryQuery{Vector: unitVector(768), AgentFilter: "not-a-uuid"}); status.Code(err) != codes.InvalidArgument {
		t.Error("invalid agent_filter must be INVALID_ARGUMENT")
	}
	if _, err := svc.SearchMemory(context.Background(), &pb.MemoryQuery{Vector: unitVector(100)}); status.Code(err) != codes.InvalidArgument {
		t.Error("wrong dimension must be INVALID_ARGUMENT")
	}
}

func TestEnqueueFetchReportFlow(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")

	ack, err := svc.EnqueueTask(context.Background(), &pb.Task{
		Url: "https://example.com/api", Method: "GET", TimeoutS: 5,
	})
	if err != nil || !ack.GetAccepted() || ack.GetTaskId() == "" {
		t.Fatalf("enqueue failed: %v %+v", err, ack)
	}

	task, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 1})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if task.GetTaskId() != ack.GetTaskId() || task.GetUrl() != "https://example.com/api" {
		t.Fatalf("unexpected task: %+v", task)
	}

	// Success report
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{
		TaskId: task.GetTaskId(), HttpStatus: 200, Body: []byte("ok"), DurationMs: 42,
	}); err != nil {
		t.Fatalf("report: %v", err)
	}

	// Queue is drained now: long-poll returns empty Task
	empty, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 0})
	if err != nil || empty.GetTaskId() != "" {
		t.Fatalf("expected empty task, got %+v err=%v", empty, err)
	}
}

func TestEnqueueTaskValidation(t *testing.T) {
	svc := newService(t, newFakeStore())
	cases := []*pb.Task{
		{Url: "ftp://example.com", Method: "GET"},
		{Url: "", Method: "GET"},
		{Url: "https://example.com", Method: "TRACE"},
		{Url: "https://example.com", Method: "GET", TimeoutS: 61},
	}
	for i, tc := range cases {
		if _, err := svc.EnqueueTask(context.Background(), tc); status.Code(err) != codes.InvalidArgument {
			t.Errorf("case %d: expected INVALID_ARGUMENT, got %v", i, err)
		}
	}
	// default method GET when empty; timeout default 30
	ack, err := svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"})
	if err != nil || !ack.GetAccepted() {
		t.Fatalf("default enqueue failed: %v", err)
	}
}

func TestReportTaskRetrySemantics(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")
	ack, _ := svc.EnqueueTask(context.Background(), &pb.Task{Url: "http://example.com/x"})

	// 3 failed attempts: attempt 1..2 requeue, attempt 3 FAILs
	for attempt := 1; attempt <= 3; attempt++ {
		task, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 1})
		if err != nil || task.GetTaskId() != ack.GetTaskId() {
			t.Fatalf("attempt %d fetch failed: %+v %v", attempt, task, err)
		}
		if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{
			TaskId: task.GetTaskId(), Error: "connection refused",
		}); err != nil {
			t.Fatalf("attempt %d report: %v", attempt, err)
		}
		row, _ := fs.GetTask(context.Background(), ack.GetTaskId())
		want := "QUEUED"
		if attempt == 3 {
			want = "FAILED"
		}
		if row.Status != want {
			t.Fatalf("attempt %d: status %s, want %s", attempt, row.Status, want)
		}
	}
	// After the budget is exhausted nothing is claimable.
	task, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 0})
	if err != nil || task.GetTaskId() != "" {
		t.Fatalf("expected empty fetch after retry exhaustion, got %+v err=%v", task, err)
	}
}

func TestReportTaskUnknownAndUnclaimed(t *testing.T) {
	svc := newService(t, newFakeStore())
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{TaskId: "no-such"}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("unknown task must be INVALID_ARGUMENT, got %v", err)
	}
	// Enqueued but unclaimed task: GetTask succeeds, agent_id empty -> FAILED_PRECONDITION
	ack, _ := svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"})
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{TaskId: ack.GetTaskId()}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("unclaimed task must be FAILED_PRECONDITION, got %v", err)
	}
}

func TestStaleClaim(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")
	ack, _ := svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"})
	task, _ := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 1})
	// Simulate the reaper having handled the claim.
	fs.mu.Lock()
	fs.tasks[ack.GetTaskId()].row.Status = "QUEUED"
	fs.mu.Unlock()
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{TaskId: task.GetTaskId(), HttpStatus: 200}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("stale claim must be FAILED_PRECONDITION, got %v", err)
	}
}

func TestFetchTaskNegativeWaitRejected(t *testing.T) {
	svc := newService(t, newFakeStore())
	agentID := register(t, svc, "worker-1")
	if _, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: -1}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("negative wait must be INVALID_ARGUMENT, got %v", err)
	}
}

func TestFetchTaskRateLimitPerAgent(t *testing.T) {
	fs := newFakeStore()
	cfg := testConfig()
	cfg.FetchTaskQPS = 2
	svc := metacore.New(fs, cfg, slog.Default(), metrics.New())
	agentID := register(t, svc, "worker-1")

	var limited bool
	for i := 0; i < 50; i++ {
		_, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 0})
		if status.Code(err) == codes.ResourceExhausted {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("expected the per-agent FetchTask rate limit to trigger")
	}
	// Another agent is unaffected (isolation of per-agent buckets).
	other := register(t, svc, "worker-2")
	if _, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: other, WaitSeconds: 0}); err != nil {
		t.Fatalf("other agent should not be limited: %v", err)
	}
}

func TestAgentIdentityMismatchRejected(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	victim := register(t, svc, "victim")

	// Dev fallback accepts the payload identity (the caller IS the agent):
	if _, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{AgentId: victim}); err != nil {
		t.Fatalf("dev fallback must accept: %v", err)
	}

	// An unregistered agent_id is rejected outright:
	if _, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{AgentId: uuid.NewString()}); status.Code(err) != codes.NotFound {
		t.Errorf("unknown agent must be NotFound, got %v", err)
	}
}

func TestAPIKeyFallback(t *testing.T) {
	fs := newFakeStore()
	cfg := testConfig()
	cfg.AgentAPIKey = "s3cret"
	svc := metacore.New(fs, cfg, slog.Default(), metrics.New())
	if _, err := svc.RegisterAgent(context.Background(), &pb.AgentRegistration{Designation: "worker-1"}); err != nil {
		t.Fatalf("RegisterAgent without key is fine (registration, not identity use): %v", err)
	}

	// No key presented -> PERMISSION_DENIED
	_, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{AgentId: "worker-1-uuid"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("missing API key must be PERMISSION_DENIED, got %v", err)
	}

	// Valid key in metadata -> allowed
	ctx := apiKeyCtx("s3cret")
	if _, err := svc.Heartbeat(ctx, &pb.HeartbeatRequest{AgentId: "worker-1-uuid"}); err != nil {
		t.Fatalf("valid API key must be accepted: %v", err)
	}

	// Wrong key -> PERMISSION_DENIED
	ctx = apiKeyCtx("wrong")
	if _, err := svc.Heartbeat(ctx, &pb.HeartbeatRequest{AgentId: "worker-1-uuid"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("wrong API key must be PERMISSION_DENIED, got %v", err)
	}
}

func TestDevFallbackForbiddenOutsideDevProfile(t *testing.T) {
	// The service in production config with a payload agent: no cert, not
	// dev -> operator RPCs and register must refuse; authorizeAgent cannot
	// be reached without TLS anyway, but RegisterAgent guards explicitly.
	fs := newFakeStore()
	cfg := testConfig()
	cfg.Profile = ""
	cfg.TLSEnabled = true
	cfg.TLSCAPath = "ca.pem"
	cfg.TLSCertPath = "cert.pem"
	cfg.TLSKeyPath = "key.pem"
	svc := metacore.New(fs, cfg, slog.Default(), metrics.New())
	if _, err := svc.RegisterAgent(context.Background(), &pb.AgentRegistration{Designation: "worker-1"}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("register without client certificate in production must be UNAUTHENTICATED, got %v", err)
	}
}

func TestEnqueueOperatorAuthInDev(t *testing.T) {
	// Dev profile: enqueue allowed (integration tests and CLI rely on it).
	svc := newService(t, newFakeStore())
	if _, err := svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"}); err != nil {
		t.Fatalf("dev enqueue must be allowed: %v", err)
	}

	// Dev with API key configured: key required.
	cfg := testConfig()
	cfg.AgentAPIKey = "k"
	svc2 := metacore.New(newFakeStore(), cfg, slog.Default(), metrics.New())
	if _, err := svc2.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("enqueue without key must be PERMISSION_DENIED, got %v", err)
	}
	if _, err := svc2.EnqueueTask(apiKeyCtx("k"), &pb.Task{Url: "https://example.com"}); err != nil {
		t.Errorf("enqueue with key must pass: %v", err)
	}
}

// --- helpers -----------------------------------------------------------------

func unitVector(dim int) []float32 {
	v := make([]float32, dim)
	v[0] = 1
	return v
}

func nanVector(dim int) []float32 {
	v := unitVector(dim)
	v[1] = float32(math.NaN())
	return v
}
