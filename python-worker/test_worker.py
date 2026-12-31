"""Worker loop tests (FR-5, FR-6): registration reuse, heartbeats,
task execution dispatch and health endpoints."""

import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import metacore_a2a_pb2 as pb2
from executor import TaskOutcome
from worker import HealthEndpoint, Worker, WorkerConfig, compute_state_hash, task_host


class FakeMetaCoreClient:
    """In-memory MetaCore stand-in for the worker loop tests."""

    def __init__(self):
        self.calls = []
        self.agent_id = "agent-uuid"
        self.verify_resolution = "MISMATCH"
        self.heartbeat_response = pb2.HeartbeatResponse(ok=True)
        self.tasks = []
        self.reported = []

    def register_agent(self, designation, role="http-executor", public_key=b""):
        self.calls.append(("register_agent", designation, role))
        return pb2.AgentID(agent_id=self.agent_id, status="ACTIVE")

    def verify_state(self, agent_id, state_hash):
        self.calls.append(("verify_state", agent_id))
        return pb2.VerificationResponse(valid=False, resolution=self.verify_resolution)

    def heartbeat(self, agent_id, state_hash, metrics=b""):
        self.calls.append(("heartbeat", agent_id, state_hash))
        return self.heartbeat_response

    def fetch_task(self, agent_id, wait_seconds=10):
        self.calls.append(("fetch_task", agent_id, wait_seconds))
        if self.tasks:
            task = self.tasks.pop(0)
            self.calls.pop()  # keep calls list bounded in the loop test
            return task
        raise StopLoop

    def report_task_result(self, task_id, http_status=0, body=b"", error="", duration_ms=0, attempt=0):
        self.reported.append((task_id, http_status, error, attempt))
        return pb2.Ack(accepted=True)


class StopLoop(Exception):
    """Raised by FakeMetaCoreClient.fetch_task to end the fetch loop."""


def make_worker(client, tmpdir):
    cfg = WorkerConfig()
    cfg.state_path = os.path.join(tmpdir, "agent_state.json")
    cfg.designation = "worker-1"
    cfg.heartbeat_interval_s = 3600
    return Worker(cfg, client)


class TestWorkerConfig(unittest.TestCase):
    def test_defaults_and_env(self):
        cfg = WorkerConfig.from_env()
        self.assertEqual(cfg.designation, "worker-1")
        self.assertEqual(cfg.metacore_addr, "127.0.0.1:50051")
        self.assertEqual(cfg.heartbeat_interval_s, 60)
        self.assertIsNone(cfg.allowed_hosts)
        self.assertEqual(cfg.concurrency, 8)
        self.assertEqual(cfg.state_path, "agent_state.json")

        env = {
            "WORKER_DESIGNATION": "worker-7",
            "WORKER_METACORE_ADDR": "metacore:50051",
            "HEARTBEAT_INTERVAL_S": "5",
            "WORKER_ALLOWED_HOSTS": "a.example.com, .b.example.com ,",
            "WORKER_CONCURRENCY": "16",
            "WORKER_STATE_PATH": "/tmp/state.json",
            "WORKER_HEALTH_BIND_ADDR": "127.0.0.1:9099",
        }
        with patch.dict(os.environ, env, clear=False):
            cfg = WorkerConfig.from_env()
        self.assertEqual(cfg.designation, "worker-7")
        self.assertEqual(cfg.metacore_addr, "metacore:50051")
        self.assertEqual(cfg.heartbeat_interval_s, 5)
        self.assertEqual(cfg.allowed_hosts, ["a.example.com", ".b.example.com"])
        self.assertEqual(cfg.concurrency, 16)
        self.assertEqual(cfg.state_path, "/tmp/state.json")
        self.assertEqual(cfg.health_addr, "127.0.0.1:9099")

    def test_invalid_concurrency_clamped(self):
        with patch.dict(os.environ, {"WORKER_CONCURRENCY": "0"}, clear=False):
            cfg = WorkerConfig.from_env()
        self.assertEqual(cfg.concurrency, 1)


class TestComputeStateHash(unittest.TestCase):
    def test_deterministic_and_sensitive(self):
        a = compute_state_hash("worker-1", 5, 2)
        self.assertEqual(a, compute_state_hash("worker-1", 5, 2))
        self.assertNotEqual(a, compute_state_hash("worker-1", 6, 2))
        self.assertEqual(len(a), 32)  # sha256


class TestTaskHost(unittest.TestCase):
    def test_never_leaks_userinfo_or_ipv6_brackets(self):
        # NFR-15: credentials embedded in a URL must never reach the logs.
        self.assertEqual(task_host("https://user:secret@example.com/x"), "example.com")
        self.assertEqual(task_host("http://[2606:4700::6810]:8080/y"), "2606:4700::6810")

    def test_extracts_host_only(self):
        self.assertEqual(task_host("https://example.com/a/b?x=1"), "example.com")
        self.assertEqual(task_host("http://example.com"), "example.com")
        self.assertEqual(task_host("garbage"), "invalid")


class TestWorkerRegistration(unittest.TestCase):
    def test_reuses_persisted_identity(self):
        client = FakeMetaCoreClient()
        with tempfile.TemporaryDirectory() as tmp:
            import state

            path = os.path.join(tmp, "agent_state.json")
            state.save_agent_id(path, "old-agent-uuid")
            worker = make_worker(client, tmp)
            worker.ensure_registered()
            self.assertEqual(worker.agent_id, "old-agent-uuid")
            register_calls = [c for c in client.calls if c[0] == "register_agent"]
            self.assertEqual(register_calls, [])

    def test_reregisters_when_unknown(self):
        client = FakeMetaCoreClient()
        client.verify_resolution = "UNKNOWN_AGENT"
        with tempfile.TemporaryDirectory() as tmp:
            import state

            state.save_agent_id(os.path.join(tmp, "agent_state.json"), "stale-uuid")
            worker = make_worker(client, tmp)
            worker.ensure_registered()
            self.assertEqual(worker.agent_id, "agent-uuid")

    def test_registers_fresh(self):
        client = FakeMetaCoreClient()
        with tempfile.TemporaryDirectory() as tmp:
            worker = make_worker(client, tmp)
            worker.ensure_registered()
            self.assertEqual(worker.agent_id, "agent-uuid")
            import state

            self.assertEqual(state.load_agent_id(worker.cfg.state_path), "agent-uuid")


class TestWorkerTaskExecution(unittest.TestCase):
    def test_success_increments_processed(self):
        client = FakeMetaCoreClient()
        with tempfile.TemporaryDirectory() as tmp:
            worker = make_worker(client, tmp)
            task = pb2.Task(task_id="t-1", url="http://example.com/x", method="GET")
            worker._slots.acquire()  # slot normally claimed by fetch_loop
            with patch(
                "worker.execute_task",
                return_value=TaskOutcome(http_status=200, body=b"ok"),
            ):
                worker._execute_and_report(task)
            self.assertEqual(worker._tasks_processed, 1)
            self.assertEqual(client.reported, [("t-1", 200, "", 0)])

    def test_failure_increments_failed(self):
        client = FakeMetaCoreClient()
        with tempfile.TemporaryDirectory() as tmp:
            worker = make_worker(client, tmp)
            task = pb2.Task(task_id="t-2", url="http://example.com/x")
            worker._slots.acquire()  # slot normally claimed by fetch_loop
            with patch("worker.execute_task", return_value=TaskOutcome(error="SSRF blocked")):
                worker._execute_and_report(task)
            self.assertEqual(worker._tasks_failed, 1)
            self.assertEqual(worker._tasks_processed, 0)
            self.assertEqual(client.reported, [("t-2", 0, "SSRF blocked", 0)])

    def test_state_hash_changes_with_counters(self):
        before = compute_state_hash("worker-1", 0, 0)
        after = compute_state_hash("worker-1", 1, 0)
        self.assertNotEqual(before, after)

    def test_reporting_failure_does_not_raise(self):
        client = FakeMetaCoreClient()

        def failing_report(*_args, **_kwargs):
            raise RuntimeError("metacore down")

        client.report_task_result = failing_report
        with tempfile.TemporaryDirectory() as tmp:
            worker = make_worker(client, tmp)
            task = pb2.Task(task_id="t-err", url="http://example.com/x")
            worker._slots.acquire()  # slot normally claimed by fetch_loop
            with patch("worker.execute_task", return_value=TaskOutcome(http_status=200)):
                worker._execute_and_report(task)  # must not raise
            # The failed report does not count as a processed task.
            self.assertEqual(worker._tasks_processed, 0)

    def test_resync_resets_counters(self):
        client = FakeMetaCoreClient()
        client.heartbeat_response = pb2.HeartbeatResponse(ok=True, instruction="RESYNC")
        with tempfile.TemporaryDirectory() as tmp:
            worker = make_worker(client, tmp)
            worker._tasks_processed = 7
            worker.agent_id = "a"
            worker.heartbeat_once()
            self.assertEqual(worker._tasks_processed, 0)


class TestFetchLoop(unittest.TestCase):
    def test_fetch_loop_dispatches_tasks(self):
        client = FakeMetaCoreClient()
        task = pb2.Task(task_id="t-loop", url="http://example.com/j")
        client.tasks = [task]

        with tempfile.TemporaryDirectory() as tmp:
            worker = make_worker(client, tmp)
            worker.agent_id = "agent-uuid"
            executed = threading.Event()

            def fake_execute_and_report(t):
                executed.set()
                worker._stop.set()

            with patch.object(worker, "_execute_and_report", side_effect=fake_execute_and_report):
                worker.fetch_loop()  # StopLoop on the empty queue ends the loop
            self.assertTrue(executed.is_set())

    def test_fetch_loop_respects_concurrency_limit(self):
        """Backpressure regression: the worker never claims more tasks than
        its executor pool can run concurrently. With 3 slots and blocked
        executions, exactly 3 fetches may happen until the tasks drain."""
        client = FakeMetaCoreClient()
        client.tasks = [pb2.Task(task_id=f"t-{i}", url=f"http://example.com/{i}") for i in range(20)]
        fetches = []

        with tempfile.TemporaryDirectory() as tmp:
            worker = make_worker(client, tmp)
            worker.cfg.concurrency = 3
            worker._pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="executor")
            worker._slots = threading.BoundedSemaphore(3)
            worker.agent_id = "agent-uuid"

            original_fetch = client.fetch_task

            def counting_fetch(agent_id, wait_seconds=10):
                task = original_fetch(agent_id, wait_seconds)
                if task.task_id:
                    fetches.append(task.task_id)
                return task

            client.fetch_task = counting_fetch

            release = threading.Event()

            def blocking_execute(**_kwargs):
                release.wait(10)
                return TaskOutcome(http_status=200)

            loop_thread = threading.Thread(target=worker.fetch_loop, daemon=True)
            with patch("worker.execute_task", side_effect=blocking_execute):
                loop_thread.start()
                # Wait until all three slots are occupied...
                deadline = time.monotonic() + 5
                while len(fetches) < 3 and time.monotonic() < deadline:
                    time.sleep(0.02)
                # ...then verify no fourth claim happens while they block.
                time.sleep(0.5)
                self.assertEqual(
                    len(fetches), 3, f"claims must be bounded by concurrency, got {len(fetches)}"
                )

                # Draining the tasks must release slots and continue claiming.
                release.set()
                deadline = time.monotonic() + 10
                while len(fetches) < 20 and time.monotonic() < deadline:
                    time.sleep(0.05)
                worker._stop.set()
                loop_thread.join(timeout=5)
            worker._pool.shutdown(wait=True)

        self.assertEqual(len(fetches), 20, f"every task must drain, got {len(fetches)}")
        self.assertEqual(len(set(fetches)), 20)


class TestHealthEndpoint(unittest.TestCase):
    def test_health_and_ready(self):
        endpoint = HealthEndpoint("127.0.0.1:0")
        thread = threading.Thread(target=endpoint.run, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{endpoint.port}"
        try:
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(f"{base}/readyz", timeout=2)
            endpoint.set_ready()
            time.sleep(0.1)
            self.assertEqual(urllib.request.urlopen(f"{base}/readyz", timeout=2).status, 200)
            self.assertEqual(urllib.request.urlopen(f"{base}/healthz", timeout=2).status, 200)
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(f"{base}/nope", timeout=2)  # 404 branch
        finally:
            endpoint.stop()


class TestWorkerRun(unittest.TestCase):
    """End-to-end run of the worker node against a fake MetaCore.

    Exercises the full lifecycle: registration, health endpoint, relay
    endpoint, heartbeat and the fetch loop — on ephemeral ports.
    """

    def test_run_completes_full_lifecycle(self):
        client = FakeMetaCoreClient()
        client.tasks = [pb2.Task(task_id="t-run", url="http://example.com/j")]
        registered_calls = []
        heartbeats = []

        orig_register = client.register_agent

        def register(designation, role="http-executor", public_key=b""):
            registered_calls.append(designation)
            return orig_register(designation, role, public_key)

        def heartbeat(agent_id, state_hash, metrics=b""):
            heartbeats.append(agent_id)
            return pb2.HeartbeatResponse(ok=True)

        client.register_agent = register
        client.heartbeat = heartbeat

        env = {
            "PROFILE": "dev",
            "GRPC_ALLOW_INSECURE": "true",
            "GRPC_ENABLE_TLS": "false",
            "WORKER_BIND_ADDR": "127.0.0.1:0",  # relay on an ephemeral port
            "WORKER_HEALTH_BIND_ADDR": "127.0.0.1:0",
            "WORKER_STATE_PATH": "ignored",  # overridden on cfg below
        }
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, env, clear=False):
                worker = make_worker(client, tmp)
                worker.cfg.health_addr = "127.0.0.1:0"
                worker.cfg.heartbeat_interval_s = 3600

                def fetch_then_stop(agent_id, wait_seconds=10):
                    if client.tasks:
                        return client.tasks.pop(0)
                    worker._stop.set()  # simulate operator shutdown
                    raise StopLoop

                client.fetch_task = fetch_then_stop
                with patch("worker.execute_task", return_value=TaskOutcome(http_status=200)):
                    worker.run()  # returns once the fetch loop drains

        self.assertEqual(registered_calls, ["worker-1"])
        self.assertEqual(heartbeats, [worker.agent_id])
        self.assertTrue(worker._stop.is_set())
        # The pool executes asynchronously: wait briefly for the report.
        deadline = time.time() + 5
        while not client.reported and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(client.reported, [("t-run", 200, "", 0)])


class TestMain(unittest.TestCase):
    def test_main_rejects_invalid_client_config(self):
        env = {
            "GRPC_ENABLE_TLS": "false",
            "GRPC_ALLOW_INSECURE": "false",
            "PROFILE": "",
        }
        with (
            patch.dict(os.environ, env, clear=False),
            patch("worker.Worker") as mock_worker_cls,
        ):
            import worker as worker_mod

            with self.assertRaises(SystemExit):
                worker_mod.main()
            mock_worker_cls.assert_not_called()

    def test_logging_level_env(self):
        import worker as worker_mod

        with patch.dict(os.environ, {"LOG_LEVEL": "debug"}, clear=False):
            self.assertEqual(worker_mod.logging_level(), 10)
        with patch.dict(os.environ, {"LOG_LEVEL": "BOGUS"}, clear=False):
            import logging

            self.assertEqual(worker_mod.logging_level(), logging.INFO)


if __name__ == "__main__":
    unittest.main()
