"""Shared pytest configuration for the Chronos V3 test suites.

Adds python-worker to sys.path so integration tests can import the client
and worker modules directly.
"""

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKER_DIR = os.path.join(REPO_ROOT, "python-worker")

for path in (REPO_ROOT, WORKER_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)
