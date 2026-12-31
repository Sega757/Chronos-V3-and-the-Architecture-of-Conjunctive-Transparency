"""Worker entrypoint: the Chronos V3 swarm executor (FR-6).

Runs three concurrent roles:
  * swarm relay endpoint — the MetaCore contract served locally (FR-1);
  * heartbeat publisher  — liveness + state commitment (FR-5);
  * task executor loop   — FetchTask -> SSRF-validated pinned outbound HTTP
                           -> ReportTaskResult (FR-6, NFR-4).

Health endpoints (NFR-14): HEALTH_BIND_ADDR /healthz + /readyz.
"""

import hashlib
import http.server
import os
import signal
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import structlog

import state as agent_state
from executor import execute_task
from metacore_client import MetaCoreClient
from server import serve  # relay endpoint (FR-1)

logger = structlog.get_logger("worker")

WORKER_VERSION = "1.0.0"
FETCH_WAIT_S = 10  # long-poll window per FetchTask (server caps at 60)


class WorkerConfig:
    """Environment-driven configuration (documented in README, FR-12)."""

    def __init__(self):
        self.designation = os.getenv("WORKER_DESIGNATION", "worker-1")
        self.metacore_addr = os.getenv("WORKER_METACORE_ADDR", "127.0.0.1:50051")
        self.heartbeat_interval_s = int(os.getenv("HEARTBEAT_INTERVAL_S", "60"))
        self.allowed_hosts = [
            h.strip() for h in os.getenv("WORKER_ALLOWED_HOSTS", "").split(",") if h.strip()
        ] or None
        self.concurrency = max(1, int(os.getenv("WORKER_CONCURRENCY", "8")))
        self.state_path = os.getenv("WORKER_STATE_PATH", "agent_state.json")
        self.health_addr = os.getenv(
            "WORKER_HEALTH_BIND_ADDR", os.getenv("HEALTH_BIND_ADDR", "127.0.0.1:9091")
        )

    @classmethod
    def from_env(cls):
        return cls()


def compute_state_hash(designation, processed, failed):
    """Opaque state commitment published via Heartbeat (FR-4/FR-5)."""
    material = f"{WORKER_VERSION}|{designation}|{processed}|{failed}".encode()
    return hashlib.sha256(material).digest()


class HealthEndpoint(threading.Thread):
    """Liveness/readiness HTTP server (NFR-14): :9091 on the worker."""

    def __init__(self, addr):
        super().__init__(name="worker-health", daemon=True)
        self._addr = addr
        self._ready = threading.Event()
        host, _, port = addr.rpartition(":")
        self._server = http.server.ThreadingHTTPServer((host or "127.0.0.1", int(port)), self._handler())
        self.port = self._server.server_address[1]

    def _handler(self):
        endpoint = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/healthz":
                    self._respond(200, b"ok")
                elif self.path == "/readyz":
                    if endpoint._ready.is_set():
                        self._respond(200, b"ready")
                    else:
                        self._respond(503, b"not registered yet")
                else:
                    self._respond(404, b"not found")

            def _respond(self, code, body):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass  # health probes must not spam the log

        return Handler

    def set_ready(self):
        self._ready.set()

    def run(self):
        self._server.serve_forever(poll_interval=0.5)

    def stop(self):
        self._server.shutdown()
        self._server.server_close()


class Worker:
    """The executor node: registration, heartbeat, task loop."""

    def __init__(self, cfg, client):
        self.cfg = cfg
        self.client = client
        self.agent_id = None
        self._stop = threading.Event()
        self._tasks_processed = 0
        self._tasks_failed = 0
        self._counters_lock = threading.Lock()
        self._health = None
        self._pool = ThreadPoolExecutor(max_workers=cfg.concurrency, thread_name_prefix="executor")
        # Backpressure: at most `concurrency` claimed-but-unreported tasks per
        # worker. Without this bound a fast worker parks dozens of tasks in
        # RUNNING that the claim reaper would later duplicate onto other
        # workers (FR-6 correctness).
        self._slots = threading.BoundedSemaphore(cfg.concurrency)

    # --- lifecycle ---------------------------------------------------------

    def ensure_registered(self):
        """Register or reuse the persisted identity (idempotent by designation)."""
        persisted = agent_state.load_agent_id(self.cfg.state_path)
        if persisted:
            try:
                resp = self.client.verify_state(persisted, b"")
                if resp.resolution != "UNKNOWN_AGENT":
                    logger.info("reusing registered agent", agent_id=persisted)
                    self.agent_id = persisted
                    return
            except Exception as exc:  # noqa: BLE001 — re-registration is the fallback
                logger.warning("state verification failed, re-registering", error=str(exc))

        resp = self.client.register_agent(self.cfg.designation, role="http-executor")
        self.agent_id = resp.agent_id
        agent_state.save_agent_id(self.cfg.state_path, self.agent_id)
        logger.info("agent registered", agent_id=self.agent_id, designation=self.cfg.designation)

    def heartbeat_once(self):
        with self._counters_lock:
            processed, failed = self._tasks_processed, self._tasks_failed
        resp = self.client.heartbeat(
            self.agent_id,
            state_hash=compute_state_hash(self.cfg.designation, processed, failed),
        )
        if resp.instruction == "RESYNC":
            logger.warning("coordinator requested RESYNC, resetting local counters")
            with self._counters_lock:
                self._tasks_processed = 0
                self._tasks_failed = 0

    def start_heartbeat(self):
        def loop():
            # run() publishes the first heartbeat at startup; this loop waits
            # a full interval before the next beat (liveness only).
            while not self._stop.wait(self.cfg.heartbeat_interval_s):
                try:
                    self.heartbeat_once()
                except Exception as exc:  # noqa: BLE001 — liveness loop must survive
                    logger.warning("heartbeat failed", error=str(exc))

        threading.Thread(target=loop, name="worker-heartbeat", daemon=True).start()

    # --- task loop -----------------------------------------------------------

    def fetch_loop(self):
        while not self._stop.is_set():
            # Backpressure: claim a slot BEFORE fetching so the worker never
            # holds more in-flight tasks than the pool can execute
            # concurrently. The slot is released when the task is empty, on
            # fetch errors, or at the end of _execute_and_report.
            if not self._slots.acquire(timeout=1.0):
                continue
            try:
                task = self.client.fetch_task(self.agent_id, wait_seconds=FETCH_WAIT_S)
                if task.task_id:
                    # Slot ownership transfers to the pool thread.
                    self._pool.submit(self._execute_and_report, task)
                else:
                    self._slots.release()
            except Exception as exc:  # noqa: BLE001 — the loop must survive
                self._slots.release()
                logger.warning("fetch_task failed", error=str(exc))
                self._stop.wait(1.0)

    def _execute_and_report(self, task):
        try:
            outcome = execute_task(
                url=task.url,
                method=task.method or "GET",
                headers=dict(task.headers) if task.headers else None,
                body=task.body or None,
                timeout_s=task.timeout_s or 0,
                allowed_hosts=self.cfg.allowed_hosts,
            )
            self.client.report_task_result(
                task_id=task.task_id,
                http_status=outcome.http_status,
                body=outcome.body,
                error=outcome.error,
                duration_ms=outcome.duration_ms,
                attempt=task.attempt,
            )
            with self._counters_lock:
                if outcome.error:
                    self._tasks_failed += 1
                else:
                    self._tasks_processed += 1
            if outcome.error:
                logger.warning(
                    "task failed",
                    task_id=task.task_id,
                    host=task_host(task.url),
                    error=outcome.error,
                )
            else:
                logger.info(
                    "task done",
                    task_id=task.task_id,
                    host=task_host(task.url),
                    http_status=outcome.http_status,
                    duration_ms=outcome.duration_ms,
                )
        except Exception as exc:  # noqa: BLE001 — never let one task kill the pool thread
            logger.error("task reporting failed", task_id=task.task_id, error=str(exc))
        finally:
            # Return the backpressure slot claimed by fetch_loop (FR-6).
            self._slots.release()

    # --- run -------------------------------------------------------------------

    def run(self):
        self.ensure_registered()

        # Health endpoint (NFR-14).
        self._health = HealthEndpoint(self.cfg.health_addr)
        self._health.start()

        # Swarm relay endpoint (FR-1): registration happens on the worker too.
        from metacore_client import MetaCoreRelayServicer

        relay_thread = threading.Thread(
            target=serve,
            kwargs={
                "servicer": MetaCoreRelayServicer(self.client),
                "install_signal_handlers": False,
            },
            name="worker-relay",
            daemon=True,
        )
        relay_thread.start()

        self.heartbeat_once()
        self._health.set_ready()
        self.start_heartbeat()

        logger.info(
            "worker active",
            agent_id=self.agent_id,
            designation=self.cfg.designation,
            metacore=self.cfg.metacore_addr,
            concurrency=self.cfg.concurrency,
            allowed_hosts=self.cfg.allowed_hosts or "any",
        )
        try:
            self.fetch_loop()
        finally:
            self.shutdown()

    def shutdown(self):
        if self._stop.is_set():
            return
        self._stop.set()
        self._pool.shutdown(wait=False)
        if self._health is not None:
            self._health.stop()
        logger.info("worker stopped")


def task_host(url):
    """Host part only — URLs never enter the logs beyond the host (NFR-15).

    urlparse().hostname strips userinfo (user:secret@host would otherwise
    leak into the JSON logs) and IPv6 brackets.
    """
    try:
        host = urlparse(url).hostname
        return host if host else "invalid"
    except (ValueError, AttributeError):
        return "invalid"


def main():
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging_level()),
    )

    try:
        client = MetaCoreClient.from_env()
    except RuntimeError as exc:
        logger.error("invalid client configuration", error=str(exc))
        sys.exit(1)

    worker = Worker(WorkerConfig.from_env(), client)
    stopping = threading.Event()

    def handle_signal(signum, _frame):
        logger.info("received signal, shutting down", signum=signum)
        stopping.set()
        worker.shutdown()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        worker.run()
    except KeyboardInterrupt:
        worker.shutdown()


def logging_level():
    import logging

    return getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO)


if __name__ == "__main__":
    main()
