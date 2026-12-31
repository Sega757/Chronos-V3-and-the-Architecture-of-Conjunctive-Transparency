# Chronos V3 — Architecture of Conjunctive Transparency

**Sovereign Agent Swarm**: a distributed swarm of autonomous software agents with a
**shared vector memory** (`swarm_memory`) and **verifiable agent states** — the two
properties we call *Conjunctive Transparency*:

- **Conjunctive** — every agent contributes to, and can search, one shared memory;
- **Transparency** — every agent's claimed state can be verified against the last
  commitment it published to the coordinator.

| Component | Language | Role |
|---|---|---|
| **MetaCore** | Go | Coordinator: agent registry, shared memory, task queue, source of truth |
| **Worker** | Python | Executor: long-polls tasks, performs SSRF-hardened outbound HTTP, reports results |
| **PostgreSQL + pgvector** | — | `agents` · `agent_sessions` · `swarm_memory` (VECTOR 768, HNSW) · `tasks` |

```mermaid
flowchart LR
    subgraph swarm[Workers — the swarm]
        W1[worker-1]
        W2[worker-N]
    end
    W1 & W2 -- "gRPC mTLS: RegisterAgent / Heartbeat /\nFetchTask / ReportTaskResult /\nSyncMemory / SearchMemory / VerifyState" --> MC
    MC[MetaCore coordinator] -- "pgx pool / migrations" --> PG[(PostgreSQL 16\n+ pgvector)]
    W1 -- "outbound HTTP:\nSSRF-validated + IP-pinned" --> EXT[external endpoints]
```

The worker's outbound leg deserves emphasis: every task URL passes through the
hardened SSRF/IP validator (alternative IPv4 encodings, IPv6 tunneling prefixes,
anycast/sinkhole ranges, DNS — see [docs/security.md](docs/security.md)), and the
connection itself is **pinned to the validated IP** — the HTTP client never
re-resolves the hostname, which makes DNS-rebinding between validation and use
impossible.

## Quickstart

```bash
cp .env.example .env          # set POSTGRES_PASSWORD
make certs                    # development PKI (CA + server + workers + operator)
make up                       # PostgreSQL + MetaCore + worker-1 + worker-2 (all mTLS)
docker compose ps             # every service: healthy
```

Then, from another terminal:

```bash
python3 python-worker/metacorectl.py enqueue https://example.com/api \
    --cert certs/operator.pem --key certs/operator.key --ca certs/ca.pem
```

`make down` stops the stack; data survives in the `postgres_data` volume.

## The contract (proto/metacore_a2a.proto)

| RPC | Purpose | Authorization |
|---|---|---|
| `RegisterAgent` | register/re-register by designation → `agent_id` (UUID) | prod: cert CN must equal the designation |
| `Heartbeat` | liveness + state commitment (`state_hash`) | the agent itself |
| `VerifyState` | check a claimed `state_hash` → `MATCH / MISMATCH / UNKNOWN_AGENT` | any swarm participant |
| `SyncMemory` | store one 768-dim embedding + context in the shared memory | the agent itself; global 100 RPS |
| `SearchMemory` | KNN top-k (≤100) over the shared memory, similarity ∈ [0,1] | any swarm participant |
| `FetchTask` | long-poll one atomic task claim (`FOR UPDATE SKIP LOCKED`) | the agent itself; 10 QPS/agent |
| `ReportTaskResult` | submit outcome; error → retry with exponential backoff (max 3) | the claimer |
| `EnqueueTask` | operator-facing task submission (CLI, tests) | operator identity (`CN=metacore-ops`) |

Error handling: gRPC status codes are primary; response messages additionally carry
`ResponseStatus{code, message}` for uniform application-level handling.

## Configuration

All configuration is environment-driven ([`.env.example`](.env.example) documents
the compose variables; the full list applies to the binaries).

| Variable | Default | Purpose |
|---|---|---|
| `DB_DSN` | — (required) | PostgreSQL DSN (`sslmode=require` in production) |
| `METACORE_BIND_ADDR` | `127.0.0.1:50051` | MetaCore gRPC bind |
| `WORKER_BIND_ADDR` | `127.0.0.1:50052` | Worker relay endpoint bind |
| `WORKER_METACORE_ADDR` | `127.0.0.1:50051` | Worker → MetaCore address |
| `HEALTH_BIND_ADDR` | `:9090` / `:9091` | `/healthz`, `/readyz`, `/metrics` |
| `PROFILE` | *(empty = production)* | `dev` unlocks the plaintext opt-in below |
| `GRPC_ENABLE_TLS` | `false` | enable TLS (compose sets it) |
| `GRPC_TLS_CERT_PATH` / `GRPC_TLS_KEY_PATH` | — | TLS key pair |
| `GRPC_TLS_CA_PATH` | — | client CA → mTLS with client certificate verification |
| `GRPC_ALLOW_INSECURE` | **`false`** | explicit plaintext opt-in; works only with `PROFILE=dev` |
| `HEARTBEAT_INTERVAL_S` | `60` | heartbeat period; SUSPECTED after 3×, INACTIVE after 10× |
| `MEMORY_TTL_DAYS` | `90` | shared memory TTL (GC deletes in batches) |
| `VECTOR_DIM` | `768` | must match the DDL (checked at startup) |
| `HNSW_EF_SEARCH` | `100` | per-transaction HNSW ef_search |
| `WORKER_DESIGNATION` | `worker-1` | worker identity (must equal its certificate CN) |
| `WORKER_ALLOWED_HOSTS` | *(empty)* | optional outbound domain whitelist |
| `WORKER_CONCURRENCY` | `8` | parallel task executions per worker |
| `METACORE_OPERATOR_ID` | `metacore-ops` | CN allowed to call EnqueueTask |
| `METACORE_AGENT_API_KEY` | *(empty)* | dev-profile identity fallback (metadata `x-metacore-agent-api-key`) |

### Profiles and security defaults

**TLS is the only default.** A plaintext start requires the explicit double opt-in
`PROFILE=dev` **and** `GRPC_ALLOW_INSECURE=true`, and is then only permitted on a
loopback bind. In the production profile TLS additionally requires a CA
(mTLS): agents authenticate with certificates, and the CN binds the certificate
identity to the agent designation — a spoofed `agent_id` is rejected with
`PERMISSION_DENIED` and audited (log + `metacore_authz_failures_total`).

## Operations

| Command | Purpose |
|---|---|
| `make up` / `make down` | swarm lifecycle (certs are generated if missing) |
| `make test` | unit tests: Go (`-race`) + Python with the 85% coverage gate |
| `make test-integration` | end-to-end suite (needs `TEST_DB_DSN`, PostgreSQL+pgvector) |
| `make fuzz` | property-based fuzzing of the SSRF validator (`FUZZ_EXAMPLES=10000` in CI) |
| `make lint` / `make fmt` | golangci-lint + gofmt + ruff |
| `make migrate` | apply embedded migrations manually |
| `make proto` | regenerate gRPC stubs (Go + Python) — commit the result |
| `make loadtest` | load profiles from the specification, section 6.2 |

CI runs six required checks per PR: lint (incl. gitleaks and proto drift),
unit tests (Linux + macOS), integration (pgvector service container), image
build + Trivy scan (fail on HIGH/CRITICAL), govulncheck + pip-audit, and the
coverage gate. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

- [docs/security.md](docs/security.md) — threat model, CWE coverage, mTLS design
- [docs/deployment.md](docs/deployment.md) — production deployment, migrations, backups, monitoring
- [docs/examples/](docs/examples/) — register / search client examples
- [SECURITY.md](SECURITY.md) — vulnerability reporting policy

## License

Apache-2.0 — see [LICENSE](LICENSE).
