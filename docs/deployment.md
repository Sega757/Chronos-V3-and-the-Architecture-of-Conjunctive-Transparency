# Deployment guide

## Prerequisites

- Docker + Docker Compose (for the bundled stack), or:
- Go 1.25+ (MetaCore), Python 3.12 (Worker), PostgreSQL 16 with the
  [pgvector](https://github.com/pgvector/pgvector) extension;
- your own PKI (server certificate for MetaCore, client certificates for
  workers and the operator — see [security.md](security.md)).

## Development stack

```bash
cp .env.example .env    # set POSTGRES_PASSWORD
make certs             # development PKI into certs/
make up                # db + metacore + worker-1 + worker-2
```

`make up` starts everything with mTLS using the generated certificates:
MetaCore on `127.0.0.1:50051`, health on `:9090` (MetaCore) / `:9091` (workers).
The swarm state survives restarts in the `postgres_data` volume.

## Production checklist

1. **Certificates**: issue a server certificate for MetaCore (SANs: its DNS
   name) and client certificates for every worker (CN = designation) and the
   operator (CN = your `METACORE_OPERATOR_ID`). Mount them read-only.
2. **PostgreSQL**: use a managed or dedicated instance, `sslmode=require`
   (or `verify-full` with the server CA in the DSN), separate credentials for
   the application. The pgvector extension must be available; migrations
   apply `CREATE EXTENSION IF NOT EXISTS vector` (needs appropriate rights —
   on managed databases pre-create the extension once).
3. **MetaCore**: run behind your process supervisor / orchestrator of choice
   with `PROFILE` unset. The embedded migrations are applied at startup
   (idempotent) — or run `make migrate` / `metacore -migrate-only "$DB_DSN"`
   as a release step.
4. **Workers**: one deployment unit per identity; `WORKER_DESIGNATION` must
   match the certificate CN. Set `WORKER_ALLOWED_HOSTS` to your outbound
   domain whitelist.
5. **Networks**: gRPC ports do not need external exposure — the workers
   connect to MetaCore. Publish only the health/metrics endpoints to your
   monitoring.

### Scaling limits

- one MetaCore instance (single-writer coordinator); horizontal scaling of
  the coordinator is out of scope and would require a consensus layer;
- the swarm memory is designed for up to ~5M vectors on the reference
  profile (8 vCPU / 16 GB). Beyond that, plan partitioning or an index
  benchmark gate (see the specification's risk register);
- worker count is practically unbounded — each worker is a horizontal unit
  claiming tasks atomically.

## Observability

- `/healthz` — liveness (process alive); `/readyz` — readiness (MetaCore
  verifies the PostgreSQL round-trip; workers report readiness after
  registration and the first heartbeat);
- `/metrics` — Prometheus: gRPC request counts and latency histograms per
  method, database pool gauges, task queue depth, claim latency,
  authorization failures, rate-limit rejections, agent status transitions,
  memory GC counters;
- logs are structured JSON (slog / structlog) and never contain task URLs
  (host only) or payload bodies.

## Backups (NFR-11)

The swarm state is fully contained in PostgreSQL. A nightly
`pg_dump`/`pg_dumpdb` (or managed snapshots) of the database covers both the
registry and the shared memory. Suggested schedule for the default TTL:

```cron
15 3 * * *  pg_dump -Fc "$DB_DSN" -f /backups/swarm-$(date +\%F).dump
```

Retain at least `MEMORY_TTL_DAYS` days of backups, and verify restores
quarterly (restore into a scratch database and run `make test-integration`
against it with `TEST_DB_DSN` pointing to the restored instance).

## Load testing (NFR-21)

Reference profile: 8 vCPU / 16 GB. Targets (specification §6.2):
`SyncMemory` p95 ≤ 50 ms @ 100 RPS; `Heartbeat` p95 ≤ 20 ms @ 500 RPS;
`SearchMemory` top-10 p95 ≤ 100 ms @ 1M vectors.

```bash
# seed 1M synthetic vectors (server-side generation, ~10 min)
python3 tests/load/run_load.py seed --db-dsn "$DB_DSN" --rows 1000000
# run all profiles for 60s and write the report
make loadtest LOAD_TARGET=metacore.example:50051
# or directly:
python3 tests/load/run_load.py run --target metacore.example:50051 \
    --certs-dir certs --profile all --seconds 60 --json-out load-report.json
```

The results table (p50/p95/p99 per profile, achieved RPS, errors) is the
release load report. Run it on hardware matching the reference profile.
