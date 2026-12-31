"""Swarm lifecycle integration scenario (NFR-18):
registration -> heartbeat -> sync -> verify -> search, end-to-end against a
real MetaCore with mTLS and PostgreSQL+pgvector.
"""

import time
import uuid

import grpc
import pytest


def unit_vec(dim=768, idx=0):
    v = [0.0] * dim
    v[idx] = 1.0
    return v


@pytest.mark.integration
class TestSwarmLifecycle:
    def test_register_heartbeat_sync_verify_search(self, metacore, operator, db):
        agent = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        with agent:
            # --- registration (FR-5) ------------------------------------
            resp = agent.register_agent("worker-1", role="http-executor")
            assert resp.agent_id, "MetaCore must issue an agent_id"
            assert resp.status == "ACTIVE"
            agent_id = resp.agent_id

            # idempotent re-registration keeps the identity
            resp_again = agent.register_agent("worker-1", role="http-executor")
            assert resp_again.agent_id == agent_id

            # --- heartbeat (FR-5) ---------------------------------------
            hb = agent.heartbeat(agent_id, b"state-hash-alpha")
            assert hb.ok
            assert hb.instruction == ""

            # --- VerifyState (FR-4) -------------------------------------
            assert agent.verify_state(agent_id, b"state-hash-alpha").resolution == "MATCH"
            mismatch = agent.verify_state(agent_id, b"state-hash-beta")
            assert mismatch.valid is False and mismatch.resolution == "MISMATCH"
            unknown = agent.verify_state(str(uuid.uuid4()), b"x")
            assert unknown.valid is False and unknown.resolution == "UNKNOWN_AGENT"

            # --- SyncMemory (FR-3) --------------------------------------
            r1 = agent.sync_memory(agent_id, unit_vec(768, 0), "first memory")
            assert r1.success and r1.memory_id
            r2 = agent.sync_memory(agent_id, unit_vec(768, 100), "second memory")
            assert r2.success

            with pytest.raises(grpc.RpcError) as exc_info:
                agent.sync_memory(agent_id, [0.5] * 100, "wrong dimension")
            assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT

            with pytest.raises(grpc.RpcError) as exc_info:
                agent.sync_memory(agent_id, [0.0] * 768, "zero norm")
            assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT

            # --- SearchMemory (FR-7) ------------------------------------
            res = agent.search_memory(unit_vec(768, 0), top_k=5)
            assert len(res.matches) == 2
            assert res.matches[0].memory_id == r1.memory_id
            assert res.matches[0].similarity == pytest.approx(1.0, abs=1e-6)
            assert res.matches[1].memory_id == r2.memory_id

            res = agent.search_memory(unit_vec(768, 100), top_k=1, agent_filter=agent_id)
            assert res.matches[0].memory_id == r2.memory_id

            with pytest.raises(grpc.RpcError) as exc_info:
                agent.search_memory(unit_vec(768, 0), top_k=101)
            assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT

        # The registry row reflects the published state (FR-5).
        rows = db.query(
            "SELECT designation, status FROM agents WHERE id::text = %s", (agent_id,))
        assert rows[0][0] == "worker-1"

    def test_normalize_flag_roundtrip(self, metacore, operator):
        agent = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        with agent:
            agent_id = agent.register_agent("worker-1").agent_id
            # Server-side L2 normalization (FR-3): storing an unnormalized
            # vector with normalize=True makes it unit-length, so a query
            # along the same direction (any positive scalar multiple of it)
            # matches with similarity 1.
            uniform = [5.0] * 768
            r = agent.sync_memory(agent_id, uniform, "unnormalized", normalize=True)
            assert r.success
            res = agent.search_memory([7.0] * 768, top_k=1)
            assert res.matches[0].memory_id == r.memory_id
            assert res.matches[0].similarity == pytest.approx(1.0, abs=1e-6)

    def test_heartbeat_reaper_marks_stale_then_resync(self, metacore, db):
        """Silence for 3x heartbeat interval -> SUSPECTED; the next heartbeat
        answers with a RESYNC instruction (FR-5)."""
        agent = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        with agent:
            agent_id = agent.register_agent("worker-1").agent_id

        # metacore runs with HEARTBEAT_INTERVAL_S=2 -> SUSPECTED after ~6s.
        deadline = time.monotonic() + 20
        status = None
        while time.monotonic() < deadline:
            rows = db.query("SELECT status FROM agents WHERE id::text = %s", (agent_id,))
            status = rows[0][0] if rows else None
            if status == "SUSPECTED":
                break
            time.sleep(0.5)
        assert status == "SUSPECTED", f"reaper did not mark the silent agent (got {status})"

        with agent:
            hb = agent.heartbeat(agent_id, b"state-hash-alpha")
            assert hb.ok
            assert hb.instruction == "RESYNC"
