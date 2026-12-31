// Package metacore implements the MetaCore gRPC service (FR-1, FR-3..FR-7):
// agent lifecycle, shared vector memory, state verification and the task
// queue. Authorization binds the mTLS client identity (CN = designation) to
// the payload agent_id (NFR-3, closing audit finding S-2).
package metacore

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math"
	"math/rand"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"metacore/internal/config"
	"metacore/internal/metacore/pb"
	"metacore/internal/metrics"
	"metacore/internal/store"
)

// Store is the data-layer surface consumed by the service. The concrete
// *store.Store satisfies it; unit tests provide a fake.
type Store interface {
	UpsertAgent(ctx context.Context, designation, role string, publicKey []byte) (store.Agent, error)
	GetAgentByID(ctx context.Context, id string) (store.Agent, error)
	TouchSession(ctx context.Context, agentID, remoteAddr string, stateHash []byte) error
	InsertMemory(ctx context.Context, agentID string, vector []float32, contextText string) (string, error)
	SearchMemory(ctx context.Context, vector []float32, topK int, agentFilter string, efSearch int) ([]store.MemoryMatch, error)
	EnqueueTask(ctx context.Context, taskURL, method string, headers map[string]string, body []byte, timeoutS int) (string, error)
	ClaimTask(ctx context.Context, agentID string, maxAttempts int) (*store.TaskRow, error)
	GetTask(ctx context.Context, taskID string) (store.TaskRow, error)
	CompleteTask(ctx context.Context, taskID, agentID string, httpStatus int, body []byte, errMsg string, maxAttempts int, attempt int) error
}

// Service implements pb.MetaCoreServer.
type Service struct {
	pb.UnimplementedMetaCoreServer

	store   Store
	cfg     *config.Config
	log     *slog.Logger
	metrics *metrics.Metrics

	syncBucket    *tokenBucket      // SyncMemory, global (NFR-5)
	fetchLimiters *perAgentLimiters // FetchTask, per agent (NFR-5)
}

// New builds the service.
func New(st Store, cfg *config.Config, log *slog.Logger, m *metrics.Metrics) *Service {
	return &Service{
		store:         st,
		cfg:           cfg,
		log:           log,
		metrics:       m,
		syncBucket:    newTokenBucket(cfg.SyncMemoryRPS, cfg.SyncMemoryRPS),
		fetchLimiters: newPerAgentLimiters(cfg.FetchTaskQPS),
	}
}

// PruneLimiters is invoked by the background reaper to release per-agent
// limiter state of vanished agents.
func (s *Service) PruneLimiters(maxIdle time.Duration) int {
	return s.fetchLimiters.prune(maxIdle)
}

// --- authorization (NFR-3) --------------------------------------------------

// auditSpoof records a rejected identity binding attempt (log + metric).
func (s *Service) auditSpoof(ctx context.Context, method, claimed string, id Identity) {
	s.metrics.AuthzFailures.Inc()
	s.log.Warn("authorization failure: agent identity mismatch",
		"method", method, "claimed_agent", claimed, "cert_cn", id.CN,
		"peer", peerAddr(ctx))
}

// authorizeAgent resolves the payload agent_id and verifies that the caller
// owns that identity: with mTLS the certificate CN must equal the agent's
// designation; in the dev profile the optional API key guards the fallback.
func (s *Service) authorizeAgent(ctx context.Context, method, agentID string) (store.Agent, error) {
	agent, err := s.store.GetAgentByID(ctx, agentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return agent, status.Errorf(codes.NotFound, "unknown agent_id")
		}
		return agent, status.Error(codes.Unavailable, "registry unavailable")
	}
	id := identityFromContext(ctx)
	if id.FromCert {
		if agent.Designation != id.CN {
			s.auditSpoof(ctx, method, agentID, id)
			return agent, status.Error(codes.PermissionDenied, "agent_id does not match the caller certificate identity")
		}
		return agent, nil
	}
	// Plaintext dev fallback (config validation guarantees PROFILE=dev here).
	if s.cfg.AgentAPIKey == "" {
		s.log.Warn("dev profile: unauthenticated agent identity accepted",
			"method", method, "agent", agent.Designation, "peer", peerAddr(ctx))
		return agent, nil
	}
	if !apiKeyMatches(ctx, s.cfg.AgentAPIKey) {
		s.auditSpoof(ctx, method, agentID, id)
		return agent, status.Error(codes.PermissionDenied, "invalid agent API key")
	}
	return agent, nil
}

// authorizeOperator guards operator-facing RPCs (EnqueueTask): in production
// only the operator certificate (CN = METACORE_OPERATOR_ID) may call.
func (s *Service) authorizeOperator(ctx context.Context, method string) error {
	id := identityFromContext(ctx)
	if id.FromCert {
		if id.CN != s.cfg.OperatorID {
			s.auditSpoof(ctx, method, s.cfg.OperatorID, id)
			return status.Error(codes.PermissionDenied, "operator identity required for EnqueueTask")
		}
		return nil
	}
	if s.cfg.AgentAPIKey != "" && !apiKeyMatches(ctx, s.cfg.AgentAPIKey) {
		s.auditSpoof(ctx, method, s.cfg.OperatorID, id)
		return status.Error(codes.PermissionDenied, "operator identity required for EnqueueTask")
	}
	if !s.cfg.DevProfile() {
		return status.Error(codes.PermissionDenied, "operator identity required for EnqueueTask")
	}
	return nil
}

// --- lifecycle (FR-5) --------------------------------------------------------

var designationRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

// RegisterAgent registers (idempotently, by designation) and returns the
// agent_id. Production: the caller certificate CN must equal the requested
// designation, preventing agents from registering foreign identities.
func (s *Service) RegisterAgent(ctx context.Context, req *pb.AgentRegistration) (*pb.AgentID, error) {
	designation := strings.TrimSpace(req.GetDesignation())
	if !designationRe.MatchString(designation) {
		return nil, status.Error(codes.InvalidArgument,
			"designation must match [A-Za-z0-9][A-Za-z0-9._-]{0,254}")
	}
	if len(req.GetRole()) > 255 {
		return nil, status.Error(codes.InvalidArgument, "role too long (max 255)")
	}
	if len(req.GetPublicKey()) > 4096 {
		return nil, status.Error(codes.InvalidArgument, "public_key too large (max 4096 bytes)")
	}

	id := identityFromContext(ctx)
	if id.FromCert && id.CN != designation {
		s.auditSpoof(ctx, "RegisterAgent", designation, id)
		return nil, status.Error(codes.PermissionDenied,
			"designation must match the caller certificate CN")
	}
	if !id.FromCert && !s.cfg.DevProfile() {
		return nil, status.Error(codes.Unauthenticated, "client certificate required")
	}

	agent, err := s.store.UpsertAgent(ctx, designation, req.GetRole(), req.GetPublicKey())
	if err != nil {
		s.log.Error("RegisterAgent: store failure", "err", err)
		return nil, status.Error(codes.Unavailable, "registry unavailable")
	}
	if err := s.store.TouchSession(ctx, agent.ID, peerAddr(ctx), nil); err != nil {
		s.log.Error("RegisterAgent: session seed failure", "err", err)
		return nil, status.Error(codes.Unavailable, "registry unavailable")
	}
	s.log.Info("agent registered", "agent_id", agent.ID, "designation", agent.Designation, "role", req.GetRole())
	return &pb.AgentID{
		AgentId:      agent.ID,
		Status:       agent.Status,
		StatusDetail: &pb.ResponseStatus{Code: "OK"},
	}, nil
}

// Heartbeat refreshes liveness, publishes the state commitment and returns
// an instruction ("RESYNC" when the agent was previously degraded).
func (s *Service) Heartbeat(ctx context.Context, req *pb.HeartbeatRequest) (*pb.HeartbeatResponse, error) {
	agent, err := s.authorizeAgent(ctx, "Heartbeat", req.GetAgentId())
	if err != nil {
		return nil, err
	}
	if len(req.GetStateHash()) > 1024 {
		return nil, status.Error(codes.InvalidArgument, "state_hash too large (max 1024 bytes)")
	}
	instruction := ""
	switch agent.Status {
	case "SUSPECTED", "INACTIVE":
		instruction = "RESYNC"
	}
	if err := s.store.TouchSession(ctx, agent.ID, peerAddr(ctx), req.GetStateHash()); err != nil {
		s.log.Error("Heartbeat: store failure", "err", err)
		return nil, status.Error(codes.Unavailable, "registry unavailable")
	}
	return &pb.HeartbeatResponse{
		Ok:          true,
		Instruction: instruction,
		Status:      &pb.ResponseStatus{Code: "OK"},
	}, nil
}

// authorizeParticipant guards read-only swarm RPCs (VerifyState,
// SearchMemory): any authenticated participant may call them, anonymous
// callers may not (NFR-3 defense in depth — the transport already requires
// client certificates in production, this holds the line at the service
// layer for every profile).
func (s *Service) authorizeParticipant(ctx context.Context, method string) error {
	id := identityFromContext(ctx)
	if id.FromCert {
		return nil
	}
	if !s.cfg.DevProfile() {
		return status.Error(codes.Unauthenticated,
			"client certificate required (mTLS is mandatory outside the dev profile)")
	}
	if s.cfg.AgentAPIKey == "" {
		s.log.Warn("dev profile: unauthenticated participant call accepted",
			"method", method, "peer", peerAddr(ctx))
		return nil
	}
	if !apiKeyMatches(ctx, s.cfg.AgentAPIKey) {
		s.auditSpoof(ctx, method, "participant", id)
		return status.Error(codes.PermissionDenied, "invalid agent API key")
	}
	return nil
}

// VerifyState compares a claimed state_hash with the last commitment
// published by that agent (FR-4).
func (s *Service) VerifyState(ctx context.Context, req *pb.VerificationRequest) (*pb.VerificationResponse, error) {
	if err := s.authorizeParticipant(ctx, "VerifyState"); err != nil {
		return nil, err
	}
	if req.GetAgentId() == "" {
		return nil, status.Error(codes.InvalidArgument, "agent_id is required")
	}
	agent, err := s.store.GetAgentByID(ctx, req.GetAgentId())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Conjunctive transparency: any swarm participant may verify
			// any other participant, unknown agents included.
			return &pb.VerificationResponse{Valid: false, Resolution: "UNKNOWN_AGENT"}, nil
		}
		return nil, status.Error(codes.Unavailable, "registry unavailable")
	}
	if len(agent.StateHash) == 0 {
		return &pb.VerificationResponse{Valid: false, Resolution: "MISMATCH"}, nil
	}
	if bytes.Equal(agent.StateHash, req.GetStateHash()) {
		return &pb.VerificationResponse{Valid: true, Resolution: "MATCH"}, nil
	}
	return &pb.VerificationResponse{Valid: false, Resolution: "MISMATCH"}, nil
}

// --- shared memory (FR-3, FR-7) ----------------------------------------------

// validateVector enforces: exactly VECTOR_DIM finite floats, norm > 0.
func validateVector(vec []float32, dim int) error {
	if len(vec) != dim {
		return status.Errorf(codes.InvalidArgument,
			"vector must contain exactly %d elements (got %d)", dim, len(vec))
	}
	for _, v := range vec {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return status.Error(codes.InvalidArgument, "vector must contain only finite values")
		}
	}
	var norm float64
	for _, v := range vec {
		norm += float64(v) * float64(v)
	}
	if norm == 0 {
		return status.Error(codes.InvalidArgument, "vector norm must be > 0")
	}
	return nil
}

// l2Normalize rescales v in place to unit length (FR-3, optional flag).
func l2Normalize(v []float32) {
	var norm float64
	for _, x := range v {
		norm += float64(x) * float64(x)
	}
	norm = math.Sqrt(norm)
	for i := range v {
		v[i] = float32(float64(v[i]) / norm)
	}
}

// SyncMemory stores one embedding of the calling agent into the swarm
// memory (FR-3). DB failures surface as UNAVAILABLE for client retries.
//
// The vector is ALWAYS L2-normalized server-side (on a copy — the request
// message is never mutated): similarity is cosine-based (see SearchMemory),
// which is only well-defined for unit vectors. The `normalize` request flag
// is accepted for contract compatibility and is implied for every write.
func (s *Service) SyncMemory(ctx context.Context, req *pb.MemoryPayload) (*pb.SyncResult, error) {
	if _, err := s.authorizeAgent(ctx, "SyncMemory", req.GetAgentId()); err != nil {
		return nil, err
	}
	if !s.syncBucket.allow() {
		s.metrics.RateLimited.Inc()
		return nil, status.Error(codes.ResourceExhausted, "SyncMemory rate limit exceeded (100 rps global)")
	}
	if err := validateVector(req.GetVector(), s.cfg.VectorDim); err != nil {
		return nil, err
	}
	if len(req.GetContext()) > 65536 {
		return nil, status.Error(codes.InvalidArgument, "context too large (max 64 KiB)")
	}
	vec := make([]float32, len(req.GetVector()))
	copy(vec, req.GetVector())
	l2Normalize(vec)
	memoryID, err := s.store.InsertMemory(ctx, req.GetAgentId(), vec, req.GetContext())
	if err != nil {
		s.log.Error("SyncMemory: store failure", "err", err)
		return nil, status.Error(codes.Unavailable, "memory store unavailable; retry")
	}
	return &pb.SyncResult{
		Success:  true,
		MemoryId: memoryID,
		Status:   &pb.ResponseStatus{Code: "OK"},
	}, nil
}

// SearchMemory runs the KNN query over the shared memory (FR-7). The query
// vector is L2-normalized server-side so similarity has a deterministic
// scale regardless of the caller's input magnitude.
func (s *Service) SearchMemory(ctx context.Context, req *pb.MemoryQuery) (*pb.MemoryMatches, error) {
	if err := s.authorizeParticipant(ctx, "SearchMemory"); err != nil {
		return nil, err
	}
	if err := validateVector(req.GetVector(), s.cfg.VectorDim); err != nil {
		return nil, err
	}
	query := make([]float32, len(req.GetVector()))
	copy(query, req.GetVector())
	l2Normalize(query)
	topK := int(req.GetTopK())
	if topK == 0 {
		topK = 10
	}
	if topK < 0 || topK > 100 {
		return nil, status.Error(codes.InvalidArgument, "top_k must be within 1..100")
	}
	if req.GetAgentFilter() != "" {
		if _, err := uuid.Parse(req.GetAgentFilter()); err != nil {
			return nil, status.Error(codes.InvalidArgument, "agent_filter must be a UUID")
		}
	}
	matches, err := s.store.SearchMemory(ctx, query, topK, req.GetAgentFilter(), s.cfg.HNSWEFSearch)
	if err != nil {
		s.log.Error("SearchMemory: store failure", "err", err)
		return nil, status.Error(codes.Unavailable, "memory search unavailable; retry")
	}
	resp := &pb.MemoryMatches{Status: &pb.ResponseStatus{Code: "OK"}}
	for _, m := range matches {
		resp.Matches = append(resp.Matches, &pb.MemoryMatch{
			MemoryId:   m.MemoryID,
			AgentId:    m.AgentID,
			Similarity: m.Similarity,
			Context:    m.Context,
		})
	}
	return resp, nil
}

// --- task queue (FR-6) --------------------------------------------------------

var allowedMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true,
}

// validateTaskURL performs the coordinator-side structural validation of an
// enqueued URL. Deep SSRF filtering (alternative IP encodings, DNS,
// pinning) is the worker's responsibility — defense in depth, not
// duplication.
func validateTaskURL(raw string) error {
	if len(raw) == 0 || len(raw) > 2048 {
		return status.Error(codes.InvalidArgument, "url length must be 1..2048")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return status.Error(codes.InvalidArgument, "url scheme must be http or https")
	}
	if u.Host == "" {
		return status.Error(codes.InvalidArgument, "url host is required")
	}
	// Embedded userinfo (user:secret@host) is rejected up front: it never
	// reaches the worker, and it can never leak into logs or error messages
	// (CWE-598, NFR-15 — the URL itself is never echoed, only the host).
	if u.User != nil {
		return status.Error(codes.InvalidArgument, "url must not contain embedded userinfo credentials")
	}
	return nil
}

// EnqueueTask adds a task to the queue (operator/CLI surface; TZ FR-9 and
// the integration suite rely on it — the queue has no other producer).
func (s *Service) EnqueueTask(ctx context.Context, req *pb.Task) (*pb.TaskAck, error) {
	if err := s.authorizeOperator(ctx, "EnqueueTask"); err != nil {
		return nil, err
	}
	if err := validateTaskURL(req.GetUrl()); err != nil {
		return nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(req.GetMethod()))
	if method == "" {
		method = "GET"
	}
	if !allowedMethods[method] {
		return nil, status.Errorf(codes.InvalidArgument,
			"method must be one of GET, POST, PUT, PATCH, DELETE, HEAD (got %q)", method)
	}
	if req.GetTimeoutS() < 0 || req.GetTimeoutS() > 60 {
		return nil, status.Error(codes.InvalidArgument, "timeout_s must be within 0..60")
	}
	timeout := int(req.GetTimeoutS())
	if timeout == 0 {
		timeout = 30
	}

	taskID, err := s.store.EnqueueTask(ctx, req.GetUrl(), method, req.GetHeaders(), req.GetBody(), timeout)
	if err != nil {
		s.log.Error("EnqueueTask: store failure", "err", err)
		return nil, status.Error(codes.Unavailable, "task queue unavailable; retry")
	}
	return &pb.TaskAck{
		Accepted: true,
		TaskId:   taskID,
		Status:   &pb.ResponseStatus{Code: "OK"},
	}, nil
}

// FetchTask long-polls the queue and atomically claims one task (FR-6).
func (s *Service) FetchTask(ctx context.Context, req *pb.TaskRequest) (*pb.Task, error) {
	agent, err := s.authorizeAgent(ctx, "FetchTask", req.GetAgentId())
	if err != nil {
		return nil, err
	}
	if !s.fetchLimiters.allow(agent.ID) {
		s.metrics.RateLimited.Inc()
		return nil, status.Error(codes.ResourceExhausted, "FetchTask rate limit exceeded (10 QPS per agent)")
	}

	wait := time.Duration(req.GetWaitSeconds()) * time.Second
	if wait < 0 {
		return nil, status.Error(codes.InvalidArgument, "wait_seconds must be >= 0")
	}
	if wait > s.cfg.FetchTaskMaxWait {
		wait = s.cfg.FetchTaskMaxWait
	}
	deadline := time.Now().Add(wait)

	for {
		start := time.Now()
		t, err := s.store.ClaimTask(ctx, agent.ID, s.cfg.TaskMaxAttempts)
		if err == nil {
			s.metrics.TaskClaimDuration.Observe(time.Since(start).Seconds())
			return &pb.Task{
				TaskId:   t.ID,
				Url:      t.URL,
				Method:   t.Method,
				Headers:  t.Headers,
				Body:     t.Body,
				TimeoutS: int32(t.TimeoutS),
				Attempt:  int32(t.Attempts), // fencing token for ReportTaskResult
			}, nil
		}
		if !errors.Is(err, store.ErrNoTask) {
			s.log.Error("FetchTask: claim failure", "err", err)
			return nil, status.Error(codes.Unavailable, "task queue unavailable; retry")
		}
		if time.Now().After(deadline) {
			return &pb.Task{}, nil // no work within the poll window
		}
		// 150-350ms jittered poll: a fixed poll interval phase-locks with the
		// 2^n-second retry backoffs and lets one hot worker starve the rest.
		sleep := time.Duration(150+rand.Intn(200)) * time.Millisecond
		if d := time.Until(deadline); d < sleep {
			sleep = d
		}
		select {
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		case <-time.After(sleep):
		}
	}
}

// ReportTaskResult submits the outcome of a claimed task (FR-6): an error
// requeues with exponential backoff until the retry budget is exhausted.
func (s *Service) ReportTaskResult(ctx context.Context, req *pb.TaskResult) (*pb.Ack, error) {
	if req.GetTaskId() == "" {
		return nil, status.Error(codes.InvalidArgument, "task_id is required")
	}
	task, err := s.store.GetTask(ctx, req.GetTaskId())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, status.Error(codes.InvalidArgument, "unknown task_id")
		}
		return nil, status.Error(codes.Unavailable, "task queue unavailable; retry")
	}
	if task.AgentID == "" {
		return nil, status.Error(codes.FailedPrecondition, "task is not currently claimed")
	}
	// Only the claimer may report.
	if _, err := s.authorizeAgent(ctx, "ReportTaskResult", task.AgentID); err != nil {
		return nil, err
	}

	if req.GetError() != "" && len(req.GetError()) > 4096 {
		return nil, status.Error(codes.InvalidArgument, "error message too large (max 4096)")
	}

	err = s.store.CompleteTask(ctx, req.GetTaskId(), task.AgentID,
		int(req.GetHttpStatus()), req.GetBody(), req.GetError(), s.cfg.TaskMaxAttempts,
		int(req.GetAttempt()))
	if errors.Is(err, store.ErrStaleClaim) {
		return nil, status.Error(codes.FailedPrecondition,
			"task is not claimed by this agent (claim may have timed out)")
	}
	if err != nil {
		s.log.Error("ReportTaskResult: store failure", "err", err)
		return nil, status.Error(codes.Unavailable, "task queue unavailable; retry")
	}
	return &pb.Ack{Accepted: true, Status: &pb.ResponseStatus{Code: "OK"}}, nil
}

// --- helpers -----------------------------------------------------------------
