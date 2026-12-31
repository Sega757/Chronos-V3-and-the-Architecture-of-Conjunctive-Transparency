#!/usr/bin/env python3
"""Example: registering an agent and publishing its first memory (NFR-32).

Requires the development PKI (make certs) and a running stack (make up).
Run from the repository root:

    python3 docs/examples/register.py
"""

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO_ROOT, "python-worker"))

from metacore_client import MetaCoreClient  # noqa: E402

VECTOR_DIM = 768


def main():
    # The worker-1 certificate is the identity: its CN binds the agent.
    client = MetaCoreClient(
        address=os.getenv("WORKER_METACORE_ADDR", "127.0.0.1:50051"),
        tls_enabled=True,
        cert_path=os.path.join(REPO_ROOT, "certs", "worker-1.pem"),
        key_path=os.path.join(REPO_ROOT, "certs", "worker-1.key"),
        ca_path=os.path.join(REPO_ROOT, "certs", "ca.pem"),
    )
    with client:
        registration = client.register_agent("worker-1", role="http-executor")
        print(f"registered: {registration.agent_id} ({registration.status})")

        heartbeat = client.heartbeat(registration.agent_id, b"my-state-commitment")
        print(f"heartbeat ok={heartbeat.ok} instruction={heartbeat.instruction!r}")

        # A memory is any 768-dim embedding. Here: a simple unit vector.
        vector = [0.0] * VECTOR_DIM
        vector[0] = 1.0
        result = client.sync_memory(registration.agent_id, vector,
                                    context="hello, swarm")
        print(f"stored memory: {result.memory_id}")

        verification = client.verify_state(registration.agent_id,
                                           b"my-state-commitment")
        print(f"state verification: {verification.resolution} (valid={verification.valid})")


if __name__ == "__main__":
    main()
