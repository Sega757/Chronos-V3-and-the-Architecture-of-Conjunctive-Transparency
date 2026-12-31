package metacore_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"metacore/internal/metacore"
	"metacore/internal/metacore/pb"
)

// Branch-completion tests for the service layer.

func TestRegisterAgentOversizedFields(t *testing.T) {
	svc := newService(t, newFakeStore())
	if _, err := svc.RegisterAgent(context.Background(), &pb.AgentRegistration{
		Designation: "w1", Role: strings.Repeat("r", 256),
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("oversized role must be INVALID_ARGUMENT, got %v", err)
	}
	if _, err := svc.RegisterAgent(context.Background(), &pb.AgentRegistration{
		Designation: "w1", PublicKey: make([]byte, 4097),
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("oversized public_key must be INVALID_ARGUMENT, got %v", err)
	}
}

func TestRegisterAgentStoreFailure(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	fs.fail(errors.New("db down"))
	if _, err := svc.RegisterAgent(context.Background(), &pb.AgentRegistration{Designation: "w1"}); status.Code(err) != codes.Unavailable {
		t.Errorf("store failure must be UNAVAILABLE, got %v", err)
	}
}

func TestHeartbeatBranches(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")

	// Oversized state hash.
	if _, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{
		AgentId: agentID, StateHash: make([]byte, 1025),
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("oversized state_hash must be INVALID_ARGUMENT, got %v", err)
	}

	// RESYNC instruction after the agent was degraded.
	fs.mu.Lock()
	agent := fs.agents[agentID]
	agent.Status = "SUSPECTED"
	fs.agents[agentID] = agent
	fs.mu.Unlock()
	resp, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{AgentId: agentID})
	if err != nil || resp.GetInstruction() != "RESYNC" {
		t.Fatalf("SUSPECTED agent must be told to RESYNC: %+v %v", resp, err)
	}

	// Store failure surfaces as UNAVAILABLE.
	fs.fail(errors.New("db down"))
	if _, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{AgentId: agentID}); status.Code(err) != codes.Unavailable {
		t.Errorf("store failure must be UNAVAILABLE, got %v", err)
	}
}

func TestVerifyStateBranches(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")

	if _, err := svc.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: ""}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("empty agent_id must be INVALID_ARGUMENT, got %v", err)
	}
	// Agent without any published state hash -> MISMATCH (not MATCH).
	resp, err := svc.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: agentID})
	if err != nil || resp.GetResolution() != "MISMATCH" {
		t.Fatalf("no state hash published: expected MISMATCH, got %+v %v", resp, err)
	}
	// Registry outage -> UNAVAILABLE.
	fs.fail(errors.New("db down"))
	if _, err := svc.VerifyState(context.Background(), &pb.VerificationRequest{AgentId: agentID}); status.Code(err) != codes.Unavailable {
		t.Errorf("registry outage must be UNAVAILABLE, got %v", err)
	}
}

func TestSyncMemoryOversizedContext(t *testing.T) {
	svc := newService(t, newFakeStore())
	agentID := register(t, svc, "worker-1")
	if _, err := svc.SyncMemory(context.Background(), &pb.MemoryPayload{
		AgentId: agentID, Vector: unitVector(768), Context: strings.Repeat("x", 65537),
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("oversized context must be INVALID_ARGUMENT, got %v", err)
	}
}

func TestFetchTaskStoreFailure(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")
	fs.fail(errors.New("db down"))
	if _, err := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID}); status.Code(err) != codes.Unavailable {
		t.Errorf("claim failure must be UNAVAILABLE, got %v", err)
	}
}

func TestFetchTaskContextCancelled(t *testing.T) {
	svc := newService(t, newFakeStore())
	agentID := register(t, svc, "worker-1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := svc.FetchTask(ctx, &pb.TaskRequest{AgentId: agentID, WaitSeconds: 30})
	if err == nil {
		t.Fatal("cancelled context must surface an error")
	}
}

func TestReportTaskResultBranches(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	agentID := register(t, svc, "worker-1")

	// Empty task_id.
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("empty task_id must be INVALID_ARGUMENT, got %v", err)
	}
	// Oversized error.
	_, _ = svc.EnqueueTask(context.Background(), &pb.Task{Url: "https://example.com"})
	task, _ := svc.FetchTask(context.Background(), &pb.TaskRequest{AgentId: agentID, WaitSeconds: 1})
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{
		TaskId: task.GetTaskId(), Error: strings.Repeat("e", 4097),
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("oversized error must be INVALID_ARGUMENT, got %v", err)
	}
	// Store failure during report (task still claimed and RUNNING).
	fs.fail(errors.New("db down"))
	if _, err := svc.ReportTaskResult(context.Background(), &pb.TaskResult{TaskId: task.GetTaskId(), HttpStatus: 200}); status.Code(err) != codes.Unavailable {
		t.Errorf("store failure must be UNAVAILABLE, got %v", err)
	}
}

func TestSearchMemoryStoreFailure(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	register(t, svc, "worker-1")
	fs.fail(errors.New("db down"))
	if _, err := svc.SearchMemory(context.Background(), &pb.MemoryQuery{Vector: unitVector(768)}); status.Code(err) != codes.Unavailable {
		t.Errorf("search failure must be UNAVAILABLE, got %v", err)
	}
}

func TestHeartbeatUnknownAgentStoreError(t *testing.T) {
	fs := newFakeStore()
	svc := newService(t, fs)
	fs.fail(errors.New("db down"))
	// Registry outage during agent lookup also surfaces as UNAVAILABLE.
	if _, err := svc.Heartbeat(context.Background(), &pb.HeartbeatRequest{AgentId: "worker-1-uuid"}); status.Code(err) != codes.Unavailable {
		t.Errorf("lookup outage must be UNAVAILABLE, got %v", err)
	}
}

var _ = metacore.New // keep the import used if helpers change
var _ = time.Second
