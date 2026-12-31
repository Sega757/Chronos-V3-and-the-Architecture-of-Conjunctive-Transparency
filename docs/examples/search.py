#!/usr/bin/env python3
"""Example: semantic search over the shared swarm memory (NFR-32).

Requires the development PKI (make certs) and a running stack (make up) with
at least one memory stored (see register.py). Run from the repository root:

    python3 docs/examples/search.py
"""

import os
import random
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO_ROOT, "python-worker"))

from metacore_client import MetaCoreClient  # noqa: E402

VECTOR_DIM = 768


def main():
    # Any authenticated swarm participant may search the shared memory.
    client = MetaCoreClient(
        address=os.getenv("WORKER_METACORE_ADDR", "127.0.0.1:50051"),
        tls_enabled=True,
        cert_path=os.path.join(REPO_ROOT, "certs", "operator.pem"),
        key_path=os.path.join(REPO_ROOT, "certs", "operator.key"),
        ca_path=os.path.join(REPO_ROOT, "certs", "ca.pem"),
    )
    with client:
        # In a real agent this vector comes from your embedding model.
        query = [round(random.random(), 6) for _ in range(VECTOR_DIM)]
        result = client.search_memory(query, top_k=5)
        print(f"top-{len(result.matches)} matches:")
        for match in result.matches:
            print(f"  {match.memory_id}  sim={match.similarity:.4f}  "
                  f"agent={match.agent_id[:8]}…  context={match.context[:40]!r}")


if __name__ == "__main__":
    main()
