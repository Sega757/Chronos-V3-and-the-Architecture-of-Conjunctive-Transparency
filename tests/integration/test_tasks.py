"""Task queue integration scenarios (NFR-18):
fetch -> validate (SSRF) -> report, retries, and concurrent claim by two
workers.

The outbound targets are deliberately private addresses: the worker's SSRF
filter rejects them BEFORE any connection, which both proves the filter is
in the real execution path and exercises the full retry -> FAILED flow.
(The pinned happy path is covered by unit tests with mocked transports —
CI runners cannot expose public addresses.)
"""

import grpc
import pytest


@pytest.mark.integration
class TestTaskQueue:
    def test_enqueue_requires_operator_identity(self, metacore, operator):
        # A worker certificate belongs to an agent, not to the operator:
        # the swarm must refuse task submission from it (NFR-3).
        worker_client = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        with worker_client:
            worker_client.register_agent("worker-1")
            with pytest.raises(grpc.RpcError) as exc_info:
                worker_client.enqueue_task("https://example.com/x")
            assert exc_info.value.code() == grpc.StatusCode.PERMISSION_DENIED

    def test_enqueue_validation(self, metacore, operator):
        for bad_task in (
            "ftp://example.com/x",
            "https://",
            "http://",
            "https://user:secret@example.com/x",  # userinfo never reaches the queue
        ):
            with pytest.raises(grpc.RpcError) as exc_info:
                operator.enqueue_task(bad_task)
            assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT

        ack = operator.enqueue_task("https://example.com/ok", method="GET", timeout_s=10)
        assert ack.accepted and ack.task_id

    def test_ssrf_task_fails_after_retry_budget(self, metacore, operator, worker_factory, db):
        worker_factory.start("worker-1")
        ack = operator.enqueue_task("http://127.0.0.1:59999/mock-endpoint", "GET")
        assert ack.task_id

        # 3 attempts with exponential backoff (2s, 4s), then FAILED (FR-6).
        status, attempts, error, agent_id = db.wait_task_status(ack.task_id, "FAILED", timeout=40)
        assert attempts == 3
        assert "URL rejected by SSRF filter" in error
        assert "Access to private or loopback host is restricted" in error
        assert agent_id, "the last attempt must record the executor"

    def test_two_workers_drain_queue_with_retry_budget(self, metacore, operator, worker_factory, db):
        """Two full worker processes drain the queue; every task is
        attempted exactly by the retry budget and lands in FAILED with the
        SSRF rejection as the error (FR-6)."""
        acks = [operator.enqueue_task("http://127.0.0.1:59998/job", "GET") for _ in range(6)]
        worker_factory.start("worker-1")
        worker_factory.start("worker-2")

        for ack in acks:
            status, attempts, error, agent_id = db.wait_task_status(ack.task_id, "FAILED", timeout=60)
            assert attempts == 3, f"task {ack.task_id}: exactly 3 attempts, got {attempts}"
            assert "URL rejected by SSRF filter" in error
            assert agent_id, "the final attempt must record an executor"

        # Both swarm participants are registered and alive.
        rows = db.query("SELECT designation, status FROM agents ORDER BY designation")
        statuses = {row[0]: row[1] for row in rows}
        assert statuses.get("worker-1") == "ACTIVE"
        assert statuses.get("worker-2") == "ACTIVE"

    def test_concurrent_claim_is_atomic(self, metacore, operator, db):
        """The core FR-6 guarantee, deterministically: two identities claim
        the same queue concurrently and every task is handed out exactly
        once (UPDATE ... FOR UPDATE SKIP LOCKED)."""
        import threading

        acks = [operator.enqueue_task("http://127.0.0.1:59997/atomic", "GET") for _ in range(10)]

        w1 = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        w2 = metacore.client(metacore.certs.worker2_cert, metacore.certs.worker2_key)
        with w1, w2:
            id1 = w1.register_agent("worker-1").agent_id
            id2 = w2.register_agent("worker-2").agent_id

            claimed = {"w1": [], "w2": []}

            def drain(client, agent_id, bucket):
                for _ in range(len(acks)):  # bounded: stop on empty queue
                    task = client.fetch_task(agent_id, wait_seconds=0)
                    if not task.task_id:
                        return
                    claimed[bucket].append(task.task_id)

            threads = [
                threading.Thread(target=drain, args=(w1, id1, "w1")),
                threading.Thread(target=drain, args=(w2, id2, "w2")),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)

        all_claimed = claimed["w1"] + claimed["w2"]
        assert len(all_claimed) == len(acks), \
            f"every task must be claimed exactly once: {len(all_claimed)} != {len(acks)}"
        assert len(set(all_claimed)) == len(all_claimed), "no task may be claimed twice"
        assert claimed["w1"] and claimed["w2"], \
            f"both pollers must participate in the drain: {claimed}"

    def test_stale_attempt_report_is_fenced(self, metacore, operator, db):
        """Fencing token (FR-6): a report carrying a previous attempt's
        token must be rejected while a later attempt is live."""
        ack = operator.enqueue_task("http://127.0.0.1:59996/fence", "GET")
        w1 = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        with w1:
            agent_id = w1.register_agent("worker-1").agent_id
            first = w1.fetch_task(agent_id, wait_seconds=1)
            assert first.task_id == ack.task_id
            assert first.attempt == 1

            # Simulate the claim reaper: requeue and let the same agent
            # claim again — the live execution is now attempt 2.
            db.exec(
                "UPDATE tasks SET status = 'QUEUED', claimed_at = NULL, "
                "next_attempt_at = NULL, agent_id = NULL WHERE id::text = %s",
                (ack.task_id,),
            )
            second = w1.fetch_task(agent_id, wait_seconds=1)
            assert second.attempt == 2

            # The late report from attempt 1 must be rejected...
            with pytest.raises(grpc.RpcError) as exc_info:
                w1.report_task_result(first.task_id, http_status=200, attempt=1)
            assert exc_info.value.code() == grpc.StatusCode.FAILED_PRECONDITION
            # ...and the live attempt stays untouched.
            status, attempts, _error, _agent = db.task_row(ack.task_id)
            assert (status, attempts) == ("RUNNING", 2)

            # The current attempt's report completes the task.
            w1.report_task_result(first.task_id, http_status=200, attempt=2)
            status, attempts, _error, _agent = db.task_row(ack.task_id)
            assert (status, attempts) == ("DONE", 2)

    def test_fetch_empty_queue_long_poll(self, metacore, operator):
        """FetchTask on an empty queue returns an empty Task after the poll
        window (no busy-wait spin, no error)."""
        agent = metacore.client(metacore.certs.worker2_cert, metacore.certs.worker2_key)
        with agent:
            agent_id = agent.register_agent("worker-2").agent_id
            import time
            started = time.monotonic()
            task = agent.fetch_task(agent_id, wait_seconds=2)
            elapsed = time.monotonic() - started
            assert task.task_id == ""
            assert elapsed >= 1.5, "the long-poll window must be honored"
