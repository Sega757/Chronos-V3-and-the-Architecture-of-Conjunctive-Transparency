#!/usr/bin/env python3
"""metacorectl — operator CLI for the Chronos V3 swarm (FR-9).

Manual operations and smoke tests against a live MetaCore: agent
registration, memory search, task submission and state verification.

Environment (or flags): WORKER_METACORE_ADDR, GRPC_ENABLE_TLS,
GRPC_TLS_CERT_PATH / GRPC_TLS_KEY_PATH / GRPC_TLS_CA_PATH. The operator
identity (CN=metacore-ops) is required for `enqueue` in production.

Examples:
  python3 metacorectl.py register --designation worker-1 \
      --cert certs/worker-1.pem --key certs/worker-1.key --ca certs/ca.pem
  python3 metacorectl.py enqueue https://example.com/api --method GET
  python3 metacorectl.py search --random-vector --top-k 5
  python3 metacorectl.py verify --agent-id <uuid> --state-hash-file hash.bin
"""

import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from metacore_client import MetaCoreClient

VECTOR_DIM = 768


def build_client(args):
    return MetaCoreClient(
        address=args.target,
        tls_enabled=not args.insecure,
        cert_path=args.cert or os.getenv("GRPC_TLS_CERT_PATH"),
        key_path=args.key or os.getenv("GRPC_TLS_KEY_PATH"),
        ca_path=args.ca or os.getenv("GRPC_TLS_CA_PATH"),
        timeout_s=15.0,
    )


def cmd_register(args):
    client = build_client(args)
    with client:
        resp = client.register_agent(args.designation, role=args.role)
        print(json.dumps({"agent_id": resp.agent_id, "status": resp.status}))


def cmd_enqueue(args):
    headers = {}
    for item in args.header or []:
        name, _, value = item.partition(":")
        if not name.strip() or not value.strip():
            raise SystemExit(f"invalid header (expected 'Name: value'): {item!r}")
        headers[name.strip()] = value.strip()
    client = build_client(args)
    with client:
        ack = client.enqueue_task(
            args.url,
            method=args.method,
            headers=headers,
            timeout_s=args.timeout,
        )
        print(json.dumps({"accepted": ack.accepted, "task_id": ack.task_id}))


def cmd_search(args):
    if args.random_vector:
        vector = [round(random.random(), 6) for _ in range(VECTOR_DIM)]
    else:
        with open(args.vector_file, encoding="utf-8") as fh:
            vector = json.load(fh)
        if not isinstance(vector, list) or len(vector) != VECTOR_DIM:
            raise SystemExit(f"vector file must contain a JSON list of {VECTOR_DIM} floats")

    client = build_client(args)
    with client:
        res = client.search_memory(vector, top_k=args.top_k, agent_filter=args.agent_id or "")
        out = [
            {
                "memory_id": m.memory_id,
                "agent_id": m.agent_id,
                "similarity": round(m.similarity, 6),
                "context": m.context,
            }
            for m in res.matches
        ]
        print(json.dumps(out, indent=2))


def cmd_verify(args):
    state_hash = b""
    if args.state_hash_file:
        with open(args.state_hash_file, "rb") as fh:
            state_hash = fh.read()
    elif args.state_hash:
        state_hash = args.state_hash.encode()
    client = build_client(args)
    with client:
        res = client.verify_state(args.agent_id, state_hash)
        print(json.dumps({"valid": res.valid, "resolution": res.resolution}))


def main():
    parser = argparse.ArgumentParser(description="metacorectl — Chronos V3 operator CLI")
    parser.add_argument("--target", default=os.getenv("WORKER_METACORE_ADDR", "127.0.0.1:50051"))
    parser.add_argument("--cert", help="client certificate (operator or agent)")
    parser.add_argument("--key", help="client key")
    parser.add_argument("--ca", help="trusted CA")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="plaintext connection (requires PROFILE=dev on the server)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("register", help="register an agent by designation")
    p.add_argument("--designation", required=True)
    p.add_argument("--role", default="http-executor")
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("enqueue", help="submit a task to the queue (operator identity)")
    p.add_argument("url")
    p.add_argument("--method", default="GET")
    p.add_argument("--header", action="append", help="HTTP header 'Name: value' (repeatable)")
    p.add_argument("--timeout", type=int, default=30)
    p.set_defaults(func=cmd_enqueue)

    p = sub.add_parser("search", help="KNN search over the swarm memory")
    p.add_argument(
        "--random-vector",
        action="store_true",
        help="search with a random vector (smoke test)",
    )
    p.add_argument("--vector-file", help="JSON file with 768 floats")
    p.add_argument("--top-k", type=int, default=10)
    p.add_argument("--agent-id", default="")
    p.set_defaults(func=cmd_search)

    p = sub.add_parser("verify", help="verify an agent's state commitment")
    p.add_argument("--agent-id", required=True)
    p.add_argument("--state-hash", help="hex-encoded state hash")
    p.add_argument("--state-hash-file", help="binary file with the state hash")
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    if args.cmd == "search" and not args.random_vector and not args.vector_file:
        parser.error("search requires --random-vector or --vector-file")
    if args.cmd == "verify" and args.state_hash and args.state_hash_file:
        parser.error("use either --state-hash or --state-hash-file, not both")
    args.func(args)


if __name__ == "__main__":
    main()
