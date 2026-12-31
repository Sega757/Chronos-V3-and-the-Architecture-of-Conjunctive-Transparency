// Package store implements the data layer of MetaCore (FR-10, FR-11): a
// pgx v5 connection pool over PostgreSQL+pgvector with embedded
// golang-migrate migrations. All UUIDs cross the boundary as strings
// (::text / ::uuid casts) and vectors as pgvector literals built by
// FormatVector — no driver-specific types leak into the service layer.
package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres" // postgres:// scheme for migrate
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"metacore/migrations"
)

// Sentinel errors surfaced to the service layer.
var (
	ErrNotFound   = errors.New("not found")
	ErrNoTask     = errors.New("no task available")
	ErrStaleClaim = errors.New("task is not claimed by this agent")
)

// Agent is a registry row.
type Agent struct {
	ID          string
	Designation string
	Status      string // ACTIVE | SUSPECTED | INACTIVE
	Role        string
	PublicKey   []byte
	StateHash   []byte
	LastSync    time.Time
}

// TaskRow is a task queue row.
type TaskRow struct {
	ID       string
	AgentID  string // executor; empty until claimed
	URL      string
	Method   string
	Headers  map[string]string
	Body     []byte
	Status   string
	Attempts int
	TimeoutS int
}

// MemoryMatch is one KNN search result.
type MemoryMatch struct {
	MemoryID   string
	AgentID    string
	Similarity float32
	Context    string
}

// Store wraps the pgx pool (pool sizing per FR-10).
type Store struct {
	pool *pgxpool.Pool
}

// PoolConfig returns the tuned pool configuration (FR-10).
func PoolConfig(dsn string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("invalid DB_DSN: %w", err)
	}
	cfg.MaxConns = 20
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	return cfg, nil
}

// Open establishes the pool, verifies connectivity and that the swarm_memory
// vector dimension matches the configured VECTOR_DIM.
func Open(ctx context.Context, dsn string, vectorDim int) (*Store, error) {
	cfg, err := PoolConfig(dsn)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to open pgx pool: %w", err)
	}
	s := &Store{pool: pool}
	if err := s.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres is not reachable (check DB_DSN): %w", err)
	}
	if err := s.checkVectorDim(ctx, vectorDim); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) checkVectorDim(ctx context.Context, vectorDim int) error {
	var ddlDim int
	err := s.pool.QueryRow(ctx,
		`SELECT atttypmod FROM pg_attribute
		 WHERE attrelid = 'swarm_memory'::regclass AND attname = 'embedding'`).Scan(&ddlDim)
	if err != nil {
		return fmt.Errorf("cannot read embedding dimension (are migrations applied?): %w", err)
	}
	if ddlDim != vectorDim {
		return fmt.Errorf(
			"VECTOR_DIM=%d does not match the swarm_memory DDL (VECTOR(%d)); changing the dimension requires a new migration",
			vectorDim, ddlDim)
	}
	return nil
}

// Close releases the pool.
func (s *Store) Close() { s.pool.Close() }

// Ping checks connectivity (readiness probe, FR-14 / NFR-14).
func (s *Store) Ping(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, "SELECT 1"); err != nil {
		return err
	}
	return nil
}

// PoolStats exposes pool counters for Prometheus (NFR-13).
func (s *Store) PoolStats() (total, idle, acquired int32) {
	st := s.pool.Stat()
	return st.TotalConns(), st.IdleConns(), st.AcquiredConns()
}

// Migrate applies all embedded migrations idempotently (FR-10).
func Migrate(dsn string) error {
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("failed to open embedded migrations: %w", err)
	}
	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	if err != nil {
		return fmt.Errorf("failed to init migrate: %w", err)
	}
	defer func() {
		_, _ = m.Close() // best effort: source and database handles
	}()
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migration failed: %w", err)
	}
	return nil
}

// --- vector helpers ---------------------------------------------------------

// FormatVector renders a float slice as a pgvector literal: [1.5,2.25,...].
func FormatVector(vec []float32) string {
	var b []byte
	b = append(b, '[')
	for i, v := range vec {
		if i > 0 {
			b = append(b, ',')
		}
		b = strconv.AppendFloat(b, float64(v), 'g', -1, 32)
	}
	b = append(b, ']')
	return string(b)
}

// --- agents & sessions (FR-5) -----------------------------------------------

// UpsertAgent registers or re-registers an agent by designation
// (idempotent), returning the resulting agent.
func (s *Store) UpsertAgent(ctx context.Context, designation, role string, publicKey []byte) (Agent, error) {
	var pubKey *string
	if len(publicKey) > 0 {
		enc := base64.StdEncoding.EncodeToString(publicKey)
		pubKey = &enc
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO agents (id, designation, role, public_key, status, last_sync)
		VALUES ($1::uuid, $2, $3, $4, 'ACTIVE', now())
		ON CONFLICT (designation) DO UPDATE SET
			role = EXCLUDED.role,
			public_key = EXCLUDED.public_key,
			status = 'ACTIVE',
			last_sync = now()
		RETURNING id::text, designation, status, role, COALESCE(public_key, ''), COALESCE(state_hash, ''), last_sync`,
		uuid.NewString(), designation, role, pubKey)
	return scanAgent(row)
}

// GetAgentByID fetches an agent; ErrNotFound when unknown.
func (s *Store) GetAgentByID(ctx context.Context, id string) (Agent, error) {
	row := s.pool.QueryRow(ctx, agentSelect+` WHERE id = $1::uuid`, id)
	return scanAgent(row)
}

// GetAgentByDesignation fetches an agent by designation; ErrNotFound when unknown.
func (s *Store) GetAgentByDesignation(ctx context.Context, designation string) (Agent, error) {
	row := s.pool.QueryRow(ctx, agentSelect+` WHERE designation = $1`, designation)
	return scanAgent(row)
}

const agentSelect = `
	SELECT id::text, designation, status, role, COALESCE(public_key, ''), COALESCE(state_hash, ''), last_sync
	FROM agents`

func scanAgent(row pgx.Row) (Agent, error) {
	var a Agent
	var pubKey, stateHash string
	err := row.Scan(&a.ID, &a.Designation, &a.Status, &a.Role, &pubKey, &stateHash, &a.LastSync)
	if errors.Is(err, pgx.ErrNoRows) {
		return Agent{}, ErrNotFound
	}
	if err != nil {
		return Agent{}, err
	}
	// Corrupt base64 in the registry is tampering or data damage — never
	// silently degrade to a zero value the caller would treat as a
	// legitimate (empty) commitment.
	a.PublicKey, err = base64.StdEncoding.DecodeString(pubKey)
	if err != nil {
		return Agent{}, fmt.Errorf("corrupt public_key for agent %s: %w", a.ID, err)
	}
	a.StateHash, err = base64.StdEncoding.DecodeString(stateHash)
	if err != nil {
		return Agent{}, fmt.Errorf("corrupt state_hash for agent %s: %w", a.ID, err)
	}
	return a, nil
}

// TouchSession refreshes the liveness session of an agent and resets its
// status to ACTIVE. stateHash may be nil (keep the previous commitment).
func (s *Store) TouchSession(ctx context.Context, agentID, remoteAddr string, stateHash []byte) error {
	var hash *string
	if len(stateHash) > 0 {
		enc := base64.StdEncoding.EncodeToString(stateHash)
		hash = &enc
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback of a committed/failed tx is a no-op

	if _, err := tx.Exec(ctx, `
		INSERT INTO agent_sessions (agent_id, last_seen, remote_addr)
		VALUES ($1::uuid, now(), $2)
		ON CONFLICT (agent_id) DO UPDATE SET last_seen = now(), remote_addr = EXCLUDED.remote_addr`,
		agentID, remoteAddr); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE agents SET status = 'ACTIVE', last_sync = now(),
			state_hash = COALESCE($2, state_hash)
		WHERE id = $1::uuid`, agentID, hash); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// MarkStaleAgents transitions agents to SUSPECTED (silent for 3x heartbeat
// interval) and INACTIVE (10x), returning both transition counts (FR-5).
func (s *Store) MarkStaleAgents(ctx context.Context, suspectAfter, inactiveAfter time.Duration) (suspected, inactive int64, err error) {
	if err = s.Ping(ctx); err != nil {
		return 0, 0, err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE agents SET status = 'SUSPECTED'
		WHERE status = 'ACTIVE'
		  AND id IN (SELECT agent_id FROM agent_sessions
		             WHERE last_seen < now() - make_interval(secs => $1))`,
		int(suspectAfter.Seconds()))
	if err != nil {
		return 0, 0, err
	}
	suspected = tag.RowsAffected()

	tag, err = s.pool.Exec(ctx, `
		UPDATE agents SET status = 'INACTIVE'
		WHERE status IN ('ACTIVE', 'SUSPECTED')
		  AND id IN (SELECT agent_id FROM agent_sessions
		             WHERE last_seen < now() - make_interval(secs => $1))`,
		int(inactiveAfter.Seconds()))
	if err != nil {
		return suspected, 0, err
	}
	return suspected, tag.RowsAffected(), nil
}

// --- swarm memory (FR-3, FR-7, FR-8) ----------------------------------------

// InsertMemory stores one embedding; returns the new memory UUID.
func (s *Store) InsertMemory(ctx context.Context, agentID string, vector []float32, contextText string) (string, error) {
	id := uuid.NewString()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO swarm_memory (id, agent_id, embedding, context)
		VALUES ($1::uuid, $2::uuid, $3::vector, $4)`,
		id, agentID, FormatVector(vector), contextText)
	if err != nil {
		return "", err
	}
	return id, nil
}

// SearchMemory runs the KNN query with a session-local ef_search
// (HNSW), returning similarity clamped to [0,1] as 1 - L2 distance (FR-7).
func (s *Store) SearchMemory(ctx context.Context, vector []float32, topK int, agentFilter string, efSearch int) ([]MemoryMatch, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	// SET does not accept bind parameters; set_config(..., is_local=true)
	// scopes hnsw.ef_search to this transaction.
	if _, err := tx.Exec(ctx, `SELECT set_config('hnsw.ef_search', $1, true)`, strconv.Itoa(efSearch)); err != nil {
		return nil, err
	}

	// Similarity is COSINE, derived from the L2 index: both sides are unit
	// vectors, so L2^2 = 2(1 - cos) and cos = 1 - L2^2/2 — monotonically
	// equivalent to the index ordering and, unlike 1 - L2, well-defined for
	// the whole angle range instead of clamping to 0 beyond ~60 degrees.
	query := `
		SELECT m.id::text, m.agent_id::text,
		       greatest(0.0, least(1.0, 1.0 - (power(m.embedding <-> $1::vector, 2) / 2.0))) AS similarity,
		       m.context
		FROM swarm_memory m`
	args := []any{FormatVector(vector)}
	if agentFilter != "" {
		query += ` WHERE m.agent_id = $2::uuid`
		args = append(args, agentFilter)
	}
	query += ` ORDER BY m.embedding <-> $1::vector LIMIT ` + strconv.Itoa(topK)

	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MemoryMatch
	for rows.Next() {
		var m MemoryMatch
		if err := rows.Scan(&m.MemoryID, &m.AgentID, &m.Similarity, &m.Context); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteExpiredMemories removes memories older than ttlDays in batches of
// 1000 rows, returning the total number of deleted rows (FR-8).
func (s *Store) DeleteExpiredMemories(ctx context.Context, ttlDays int) (int64, error) {
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, `
			DELETE FROM swarm_memory WHERE id IN (
				SELECT id FROM swarm_memory
				WHERE created_at < now() - make_interval(days => $1)
				LIMIT 1000)`, ttlDays)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < 1000 {
			return total, nil
		}
	}
}

// --- task queue (FR-6) ------------------------------------------------------

// EnqueueTask inserts a QUEUED task; returns its UUID.
func (s *Store) EnqueueTask(ctx context.Context, url, method string, headers map[string]string, body []byte, timeoutS int) (string, error) {
	var headersParam any
	if len(headers) > 0 {
		headersParam = mustJSON(headers)
	}
	id := uuid.NewString()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO tasks (id, url, method, headers_json, body, timeout_s, status)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, 'QUEUED')`,
		id, url, method, headersParam, body, timeoutS)
	if err != nil {
		return "", err
	}
	return id, nil
}

// ClaimTask atomically claims one runnable task for the agent
// (UPDATE ... FOR UPDATE SKIP LOCKED — safe for concurrent workers, FR-6).
// ErrNoTask means the queue has nothing runnable right now.
func (s *Store) ClaimTask(ctx context.Context, agentID string, maxAttempts int) (*TaskRow, error) {
	var t TaskRow
	var headers []byte
	err := s.pool.QueryRow(ctx, `
		UPDATE tasks SET
			status = 'RUNNING', claimed_at = now(), attempts = attempts + 1, agent_id = $1::uuid
		WHERE id = (
			SELECT id FROM tasks
			WHERE status = 'QUEUED'
			  AND attempts < $2
			  AND (next_attempt_at IS NULL OR next_attempt_at <= now())
			ORDER BY created_at, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		RETURNING id::text, url, method, headers_json, body, attempts, timeout_s`,
		agentID, maxAttempts).Scan(&t.ID, &t.URL, &t.Method, &headers, &t.Body, &t.Attempts, &t.TimeoutS)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoTask
	}
	if err != nil {
		return nil, err
	}
	t.AgentID = agentID
	t.Headers = decodeHeaders(headers)
	return &t, nil
}

// GetTask fetches a task row by ID (used to authorize ReportTaskResult).
func (s *Store) GetTask(ctx context.Context, taskID string) (TaskRow, error) {
	var t TaskRow
	var headers []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, COALESCE(agent_id::text, ''), url, method, headers_json,
		       COALESCE(body, E''::bytea), status, attempts, timeout_s
		FROM tasks WHERE id = $1::uuid`, taskID).
		Scan(&t.ID, &t.AgentID, &t.URL, &t.Method, &headers, &t.Body, &t.Status, &t.Attempts, &t.TimeoutS)
	if errors.Is(err, pgx.ErrNoRows) {
		return TaskRow{}, ErrNotFound
	}
	if err != nil {
		return TaskRow{}, err
	}
	t.Headers = decodeHeaders(headers)
	return t, nil
}

// CompleteTask finalizes a claimed task: DONE on success; on a reported
// error it requeues with exponential backoff (2^attempts seconds) until the
// attempt budget is exhausted, then FAILED (FR-6). ErrStaleClaim means the
// row is not RUNNING for this agent (e.g. the reaper already handled it).
//
// attempt is the fencing token received with the claim: when > 0, the report
// must match the current attempt counter — a late report from a previous
// attempt of the same agent cannot overwrite a live execution (FR-6).
func (s *Store) CompleteTask(ctx context.Context, taskID, agentID string, httpStatus int, body []byte, errMsg string, maxAttempts int, attempt int) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE tasks SET
			status = CASE WHEN $3::text <> '' THEN
					(CASE WHEN attempts >= $5 THEN 'FAILED' ELSE 'QUEUED' END)
				ELSE 'DONE' END,
			next_attempt_at = CASE WHEN $3::text <> '' AND attempts < $5
				THEN now() + make_interval(secs => (2 ^ attempts)::int) ELSE NULL END,
			agent_id = CASE WHEN $3::text <> '' AND attempts < $5 THEN NULL ELSE agent_id END,
			claimed_at = NULL,
			result_status = CASE WHEN $3::text = '' THEN $4 ELSE result_status END,
			result_body = CASE WHEN $3::text = '' THEN $6 ELSE result_body END,
			error = CASE WHEN $3::text <> '' THEN $3 ELSE error END
		WHERE id = $1::uuid
		  AND agent_id = $2::uuid
		  AND status = 'RUNNING'
		  AND ($7::int = 0 OR attempts = $7)`,
		taskID, agentID, errMsg, httpStatus, maxAttempts, base64.StdEncoding.EncodeToString(body), attempt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrStaleClaim
	}
	return nil
}

// RequeueTimedOutTasks handles RUNNING tasks whose claim timed out without a
// report (default 10 minutes): requeue when attempts remain, FAILED
// otherwise (FR-6).
func (s *Store) RequeueTimedOutTasks(ctx context.Context, claimTimeout time.Duration, maxAttempts int) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE tasks SET
			status = CASE WHEN attempts >= $2 THEN 'FAILED' ELSE 'QUEUED' END,
			next_attempt_at = CASE WHEN attempts < $2 THEN now() ELSE next_attempt_at END,
			agent_id = CASE WHEN attempts < $2 THEN NULL ELSE agent_id END,
			claimed_at = NULL,
			error = CASE WHEN attempts >= $2 THEN 'claim timeout: no report within budget' ELSE error END
		WHERE status = 'RUNNING' AND claimed_at < now() - make_interval(secs => $1)`,
		int(claimTimeout.Seconds()), maxAttempts)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// QueueDepth returns the number of QUEUED tasks (observability, NFR-13).
func (s *Store) QueueDepth(ctx context.Context) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE status = 'QUEUED'`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// --- helpers ----------------------------------------------------------------

func decodeHeaders(raw []byte) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}
