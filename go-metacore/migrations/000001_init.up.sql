-- Chronos V3 — initial schema (FR-11, based on the audited DDL with fixes).
-- Fixes applied vs sql/postgres_schema.sql:
--   * named HNSW index with IF NOT EXISTS (audit D-1: unnamed index broke idempotent re-apply)
--   * designation is UNIQUE (audit D-3)
--   * TIMESTAMPTZ everywhere (audit D-3)
--   * state_hash / role / public_key for the agent lifecycle RPCs (FR-5)
--   * ON DELETE CASCADE for swarm_memory (data has no meaning without its agent)

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS agents (
    id          UUID PRIMARY KEY,
    designation VARCHAR(255) NOT NULL UNIQUE,
    status      VARCHAR(50)  NOT NULL DEFAULT 'ACTIVE',   -- ACTIVE | SUSPECTED | INACTIVE
    role        VARCHAR(255) NOT NULL DEFAULT '',
    public_key  TEXT,                                     -- optional, base64-encoded
    state_hash  TEXT,                                     -- base64 of the last published state commitment
    last_sync   TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_agents_status ON agents (status);

-- One row per agent: liveness sessions (FR-5). RegisterAgent seeds the row,
-- Heartbeat refreshes last_seen; the background reaper derives SUSPECTED /
-- INACTIVE statuses from it.
CREATE TABLE IF NOT EXISTS agent_sessions (
    agent_id    UUID PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    remote_addr TEXT
);

-- Shared vector memory of the swarm — the "conjunctive" part of Conjunctive
-- Transparency (VECTOR(768), HNSW / L2).
CREATE TABLE IF NOT EXISTS swarm_memory (
    id         UUID PRIMARY KEY,
    agent_id   UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    embedding  VECTOR(768) NOT NULL,
    context    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_swarm_memory_agent_id ON swarm_memory (agent_id);
CREATE INDEX IF NOT EXISTS idx_swarm_memory_hnsw ON swarm_memory
    USING hnsw (embedding vector_l2_ops);
