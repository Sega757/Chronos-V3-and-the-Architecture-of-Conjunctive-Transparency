-- Chronos V3 — task queue (FR-6, FR-11; audit Appendix В sketch).
-- Extension vs the sketch: next_attempt_at implements the exponential retry
-- backoff (max 3 attempts); timeout_s carries the per-task execution budget.

CREATE TABLE IF NOT EXISTS tasks (
    id              UUID PRIMARY KEY,
    agent_id        UUID REFERENCES agents(id) ON DELETE SET NULL,  -- executor (claimer); NULL until claimed
    url             TEXT NOT NULL,
    method          VARCHAR(16) NOT NULL DEFAULT 'GET',
    headers_json    JSONB,
    body            BYTEA,
    status          VARCHAR(16) NOT NULL DEFAULT 'QUEUED',          -- QUEUED | RUNNING | DONE | FAILED
    claimed_at      TIMESTAMPTZ,
    next_attempt_at TIMESTAMPTZ,                                     -- retry backoff gate (NULL = immediate)
    timeout_s       INT NOT NULL DEFAULT 30,
    result_status   INT,                                             -- HTTP status of the successful attempt
    result_body     TEXT,                                            -- base64-encoded response body
    error           TEXT,
    attempts        INT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Queue polling path (status + backoff gate + FIFO ordering).
CREATE INDEX IF NOT EXISTS idx_tasks_queue ON tasks (status, next_attempt_at, created_at);
-- Operational visibility of in-flight and finished work (NFR-13).
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks (status, claimed_at);
