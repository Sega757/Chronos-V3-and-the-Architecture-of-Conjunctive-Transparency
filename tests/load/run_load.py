#!/usr/bin/env python3
"""Load profile tool for the Chronos V3 swarm (NFR-21, spec section 6.2).

Subcommands:
  seed   — bulk-generate synthetic swarm_memory rows server-side (fast SQL)
  run    — run one of the load profiles against a live MetaCore:
             heartbeat : 500 RPS Heartbeat (target p95 <= 20ms)
             sync      : 100 RPS SyncMemory (target p95 <= 50ms)
             search    : 50 RPS SearchMemory top-10 (target p95 <= 100ms)
  all    — run every profile in sequence and print the summary table

Results are printed as a table and written as JSON (--json-out) for the
release load report. The benchmark targets the specification profile
(8 vCPU / 16 GB) — run it on comparable hardware.

Examples:
  python3 run_load.py seed --db-dsn "$DB_DSN" --rows 1000000
  python3 run_load.py run --target 127.0.0.1:50051 --certs-dir ../../certs \
      --profile sync --seconds 30
"""

import argparse
import json
import os
import random
import statistics
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "python-worker"))

from metacore_client import MetaCoreClient  # noqa: E402

VECTOR_DIM = 768


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


# --- seeding ------------------------------------------------------------------

def seed(args):
    import psycopg

    agent_designation = "loadtest-agent"
    with psycopg.connect(args.db_dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id::text FROM agents WHERE designation = %s", (agent_designation,))
            row = cur.fetchone()
            if row:
                agent_id = row[0]
                print(f"[seed] reusing agent {agent_id}")
            else:
                cur.execute(
                    "INSERT INTO agents (id, designation, status, role) "
                    "VALUES (gen_random_uuid(), %s, 'ACTIVE', 'loadtest') RETURNING id::text",
                    (agent_designation,))
                agent_id = cur.fetchone()[0]
                print(f"[seed] created agent {agent_id}")

            cur.execute("SELECT count(*) FROM swarm_memory WHERE agent_id = %s", (agent_id,))
            existing = cur.fetchone()[0]
            if existing >= args.rows:
                print(f"[seed] {existing} rows already present — nothing to do")
                return

            started = time.monotonic()
            print(f"[seed] generating {args.rows} synthetic vectors ({VECTOR_DIM}d)...")
            cur.execute(
                """
                INSERT INTO swarm_memory (id, agent_id, embedding, context)
                SELECT gen_random_uuid(), %s::uuid,
                       ('[' || string_agg(v::text, ',') || ']')::vector,
                       'synthetic loadtest row'
                FROM generate_series(1, %s) g
                CROSS JOIN LATERAL (
                    SELECT round(random()::numeric, 4) AS v
                    FROM generate_series(1, %s)
                ) dims
                GROUP BY g
                """,
                (agent_id, args.rows - existing, VECTOR_DIM))
            print(f"[seed] done in {time.monotonic() - started:.1f}s "
                  f"({(args.rows - existing) / max(1, time.monotonic() - started):.0f} rows/s)")


# --- profiles ------------------------------------------------------------------

class LoadWorker(threading.Thread):
    """One request worker: calls `op` in a loop until the deadline."""

    def __init__(self, op, stop_event, latencies, errors):
        super().__init__(daemon=True)
        self.op = op
        self.stop_event = stop_event
        self.latencies = latencies
        self.errors = errors

    def run(self):
        while not self.stop_event.is_set():
            started = time.monotonic()
            try:
                self.op()
                self.latencies.append(time.monotonic() - started)
            except Exception as exc:  # noqa: BLE001 — load tools count errors, not crash
                self.errors.append(str(exc))
                self.stop_event.wait(0.05)


class RateLimiter:
    def __init__(self, rps):
        self.interval = 1.0 / rps

    def wait(self):
        time.sleep(self.interval)


def run_profile(args):
    certs = {
        "cert": os.path.join(args.certs_dir, "worker-1.pem"),
        "key": os.path.join(args.certs_dir, "worker-1.key"),
        "ca": os.path.join(args.certs_dir, "ca.pem"),
    }
    if args.profile == "search":
        # Search uses the operator identity too — any authenticated caller.
        certs["cert"] = os.path.join(args.certs_dir, "operator.pem")
        certs["key"] = os.path.join(args.certs_dir, "operator.key")

    client = MetaCoreClient(address=args.target, tls_enabled=True,
                            cert_path=certs["cert"], key_path=certs["key"],
                            ca_path=certs["ca"], timeout_s=30)
    with client:
        vector = [round(random.random(), 6) for _ in range(VECTOR_DIM)]
        state_hash = b"load:" + str(random.random()).encode()

        # Search is allowed for any authenticated caller; the agent-specific
        # profiles register through the worker-1 identity.
        agent_id = None
        if args.profile != "search":
            agent_id = client.register_agent("worker-1").agent_id

        if args.profile == "heartbeat":
            rps, op = 500, (lambda: client.heartbeat(agent_id, state_hash))
        elif args.profile == "sync":
            rps, op = 100, (lambda: client.sync_memory(agent_id, vector, "loadtest"))
        elif args.profile == "search":
            rps, op = 50, (lambda: client.search_memory(vector, top_k=10))
        else:
            raise SystemExit(f"unknown profile: {args.profile}")

        latencies, errors = [], []
        stop = threading.Event()
        limiter = RateLimiter(rps)

        def throttled_op():
            limiter.wait()
            op()

        workers = [LoadWorker(throttled_op, stop, latencies, errors)
                   for _ in range(args.threads)]
        print(f"[load] {args.profile}: {rps} RPS for {args.seconds}s "
              f"({args.threads} threads)")
        for worker in workers:
            worker.start()
        time.sleep(args.seconds)
        stop.set()
        for worker in workers:
            worker.join(timeout=10)

    n = len(latencies)
    result = {
        "profile": args.profile,
        "target_rps": rps,
        "seconds": args.seconds,
        "requests": n,
        "achieved_rps": round(n / args.seconds, 1),
        "errors": len(errors),
        "p50_ms": round(percentile(latencies, 50) * 1000, 2),
        "p95_ms": round(percentile(latencies, 95) * 1000, 2),
        "p99_ms": round(percentile(latencies, 99) * 1000, 2),
    }
    return result


PROFILES = ("heartbeat", "sync", "search")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_seed = sub.add_parser("seed", help="generate synthetic swarm_memory rows")
    p_seed.add_argument("--db-dsn", required=True)
    p_seed.add_argument("--rows", type=int, default=1_000_000)

    p_run = sub.add_parser("run", help="run a load profile")
    p_run.add_argument("--target", default="127.0.0.1:50051")
    p_run.add_argument("--certs-dir", default="certs")
    p_run.add_argument("--profile", choices=PROFILES + ("all",), default="all")
    p_run.add_argument("--seconds", type=int, default=30)
    p_run.add_argument("--threads", type=int, default=8)
    p_run.add_argument("--json-out", default=None)

    args = parser.parse_args()
    if args.cmd == "seed":
        seed(args)
        return

    results = []
    profiles = PROFILES if args.profile == "all" else (args.profile,)
    for profile in profiles:
        args.profile = profile
        results.append(run_profile(args))

    print(f"\n{'profile':<10} {'reqs':>7} {'rps':>8} {'errors':>7} "
          f"{'p50 ms':>8} {'p95 ms':>8} {'p99 ms':>8}")
    for r in results:
        print(f"{r['profile']:<10} {r['requests']:>7} {r['achieved_rps']:>8.1f} "
              f"{r['errors']:>7} {r['p50_ms']:>8.2f} {r['p95_ms']:>8.2f} {r['p99_ms']:>8.2f}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        print(f"\n[load] results written to {args.json_out}")


if __name__ == "__main__":
    main()
