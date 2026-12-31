"""Integration fixtures (NFR-18): real PostgreSQL+pgvector, real MetaCore
binary, real worker processes, real mTLS certificates.

Requires:
  TEST_DB_DSN   — DSN of a PostgreSQL+pgvector instance the tests may use
                  (default targets the compose.test.yml db-test service)
  METACORE_BIN  — path to the built MetaCore binary (built by CI / `go build`)

Everything else (databases, ports, certificates) is created per session.
If TEST_DB_DSN is unreachable or METACORE_BIN is missing, the suite skips:
unit tests remain the always-on gate.
"""

import os
import secrets
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest

from metacore_client import MetaCoreClient

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_DSN = "postgres://metacore_test:metacore_test@127.0.0.1:55433/sovereign_swarm_test?sslmode=disable"

TEST_DB_DSN = os.getenv("TEST_DB_DSN", DEFAULT_DSN)
METACORE_BIN = os.getenv("METACORE_BIN") or os.path.join(REPO_ROOT, "go-metacore", "metacore")


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: end-to-end tests against real PostgreSQL")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def rewrite_dsn(dsn, database):
    parts = urlsplit(dsn)
    return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))


def admin_dsn(dsn):
    return rewrite_dsn(dsn, "postgres")


def dsn_components(dsn):
    parts = urlsplit(dsn)
    return parts.hostname, parts.port or 5432, parts.username, parts.password or "", parts.query


@pytest.fixture(scope="session")
def test_db():
    """A fresh database per test session (dropped afterwards)."""
    try:
        admin = psycopg.connect(admin_dsn(TEST_DB_DSN), autocommit=True, connect_timeout=5)
    except psycopg.OperationalError:
        pytest.skip("TEST_DB_DSN unreachable — PostgreSQL+pgvector is required for integration tests")
    name = f"chronos_it_{os.getpid()}_{secrets.token_hex(3)}"
    with admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    yield rewrite_dsn(TEST_DB_DSN, name)
    with psycopg.connect(admin_dsn(TEST_DB_DSN), autocommit=True) as conn:
        conn.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s", (name,))
        conn.execute(f'DROP DATABASE IF EXISTS "{name}"')


@pytest.fixture(scope="session")
def certs(tmp_path_factory):
    """Isolated development PKI per session (scripts/gen-certs.sh)."""
    cert_dir = tmp_path_factory.mktemp("certs")
    script = os.path.join(REPO_ROOT, "scripts", "gen-certs.sh")
    if shutil.which("bash") is None or not os.path.exists(script):
        pytest.skip("bash or scripts/gen-certs.sh unavailable")
    subprocess.run(
        ["bash", script],
        env={**os.environ, "CERT_DIR": str(cert_dir)},
        check=True, capture_output=True, timeout=60,
    )
    return SimpleCerts(
        ca=str(cert_dir / "ca.pem"),
        server_cert=str(cert_dir / "metacore.pem"),
        server_key=str(cert_dir / "metacore.key"),
        worker_cert=str(cert_dir / "worker-1.pem"),
        worker_key=str(cert_dir / "worker-1.key"),
        worker2_cert=str(cert_dir / "worker-2.pem"),
        worker2_key=str(cert_dir / "worker-2.key"),
        operator_cert=str(cert_dir / "operator.pem"),
        operator_key=str(cert_dir / "operator.key"),
    )


@dataclass
class SimpleCerts:
    ca: str
    server_cert: str
    server_key: str
    worker_cert: str
    worker_key: str
    worker2_cert: str
    worker2_key: str
    operator_cert: str
    operator_key: str


class MetaCoreHandle:
    def __init__(self, process, addr, health_port, cert_dir):
        self.process = process
        self.addr = addr
        self.health_port = health_port
        self.certs = cert_dir

    def client(self, cert_path=None, key_path=None, ca=None):
        """A gRPC client; defaults to the operator identity."""
        return MetaCoreClient(
            address=self.addr,
            tls_enabled=True,
            cert_path=cert_path or self.certs.operator_cert,
            key_path=key_path or self.certs.operator_key,
            ca_path=ca or self.certs.ca,
            timeout_s=15.0,
        )


def wait_http_ok(url, timeout=20.0):
    import urllib.error
    import urllib.request
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if urllib.request.urlopen(url, timeout=2).status == 200:
                return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    return False


@pytest.fixture(scope="session")
def metacore(test_db, certs):
    """The MetaCore binary with mTLS on, serving on an ephemeral port."""
    if not os.path.exists(METACORE_BIN):
        pytest.skip(f"MetaCore binary not found at {METACORE_BIN} (build with `go build`)")

    port = free_port()
    health_port = free_port()
    env = {
        **os.environ,
        "DB_DSN": test_db,
        "METACORE_BIND_ADDR": f"127.0.0.1:{port}",
        "HEALTH_BIND_ADDR": f"127.0.0.1:{health_port}",
        "GRPC_ENABLE_TLS": "true",
        "GRPC_TLS_CERT_PATH": certs.server_cert,
        "GRPC_TLS_KEY_PATH": certs.server_key,
        "GRPC_TLS_CA_PATH": certs.ca,
        "REAPER_INTERVAL_S": "1",          # fast maintenance for status tests
        "HEARTBEAT_INTERVAL_S": "2",        # SUSPECTED after ~6s of silence
        "MEMORY_GC_INTERVAL_S": "3600",   # GC must not delete fresh test data
    }
    log = open(f"/tmp/metacore-it-{port}.log", "w")
    proc = subprocess.Popen([METACORE_BIN], env=env, stdout=log, stderr=subprocess.STDOUT)
    handle = MetaCoreHandle(proc, f"localhost:{port}", health_port, certs)
    try:
        if proc.poll() is not None or not wait_http_ok(f"http://127.0.0.1:{health_port}/readyz"):
            raise RuntimeError("metacore did not become ready — see /tmp/metacore-it log")
        yield handle
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


@pytest.fixture(scope="session")
def operator(metacore):
    with metacore.client() as client:
        yield client


@dataclass
class WorkerHandle:
    process: subprocess.Popen
    designation: str
    health_port: int
    log_path: str


@pytest.fixture(scope="session")
def repo_root():
    return REPO_ROOT


@pytest.fixture(scope="session")
def metacore_bin():
    if not os.path.exists(METACORE_BIN):
        pytest.skip(f"MetaCore binary not found at {METACORE_BIN} (build with `go build`)")
    return METACORE_BIN


class WorkerFactory:
    def __init__(self, metacore_handle):
        self.metacore = metacore_handle
        self.workers = []

    def start(self, designation, allowed_hosts=None):
        # Idempotent: reuse a live worker with the same designation.
        for worker in self.workers:
            if worker.designation == designation and worker.process.poll() is None:
                return worker
        certs = self.metacore.certs
        cert = certs.worker_cert if designation == "worker-1" else certs.worker2_cert
        key = certs.worker_key if designation == "worker-1" else certs.worker2_key
        port = free_port()
        health_port = free_port()
        log_path = f"/tmp/worker-it-{designation}-{port}.log"
        env = {
            **os.environ,
            "WORKER_DESIGNATION": designation,
            "WORKER_METACORE_ADDR": self.metacore.addr,
            "WORKER_BIND_ADDR": f"127.0.0.1:{port}",
            "WORKER_HEALTH_BIND_ADDR": f"127.0.0.1:{health_port}",
            "GRPC_ENABLE_TLS": "true",
            "GRPC_TLS_CERT_PATH": cert,
            "GRPC_TLS_KEY_PATH": key,
            "GRPC_TLS_CA_PATH": certs.ca,
            "WORKER_STATE_PATH": f"/tmp/worker-state-{designation}-{secrets.token_hex(3)}.json",
            "WORKER_CONCURRENCY": "4",
            "HEARTBEAT_INTERVAL_S": "2",
        }
        if allowed_hosts:
            env["WORKER_ALLOWED_HOSTS"] = ",".join(allowed_hosts)
        log = open(log_path, "w")
        proc = subprocess.Popen(
            ["python3", "-u", "worker.py"],
            cwd=os.path.join(REPO_ROOT, "python-worker"),
            env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        handle = WorkerHandle(proc, designation, health_port, log_path)
        self.workers.append(handle)
        # wait for readiness
        if not wait_http_ok(f"http://127.0.0.1:{health_port}/readyz", timeout=30):
            handle.stop()
            raise RuntimeError(f"worker {designation} did not become ready — see {log_path}")
        return handle

    def stop_all(self):
        for worker in self.workers:
            worker.stop()


def stop_worker(handle):
    handle.process.send_signal(signal.SIGTERM)
    try:
        handle.process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        handle.process.kill()


WorkerHandle.stop = stop_worker


@pytest.fixture(scope="session")
def worker_factory(metacore):
    factory = WorkerFactory(metacore)
    yield factory
    factory.stop_all()


class DB:
    """Direct PostgreSQL access for test assertions."""

    def __init__(self, dsn):
        self.dsn = dsn

    def query(self, sql, params=()):
        with psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall()

    def exec(self, sql, params=()):
        with psycopg.connect(self.dsn, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)

    def task_row(self, task_id):
        return self.query(
            "SELECT status, attempts, COALESCE(error, ''), COALESCE(agent_id::text, '') "
            "FROM tasks WHERE id::text = %s", (task_id,))[0]

    def wait_task_status(self, task_id, status, timeout=45.0):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            last = self.task_row(task_id)
            if last and last[0] == status:
                return last
            time.sleep(0.5)
        raise AssertionError(f"task {task_id} did not reach {status}; last state: {last}")


@pytest.fixture(scope="session")
def db(test_db):
    return DB(test_db)
