"""Security integration scenarios (NFR-2, NFR-3 — closes S-1, S-2):
mTLS identity binding and the secure-by-default startup refusal.
"""

import os
import subprocess
import uuid

import grpc
import pytest


@pytest.mark.integration
class TestMTLSIdentity:
    def test_spoofed_agent_id_rejected(self, metacore, operator):
        w1 = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        w2 = metacore.client(metacore.certs.worker2_cert, metacore.certs.worker2_key)
        with w1, w2:
            victim = w1.register_agent("worker-1").agent_id
            w2.register_agent("worker-2")

            with pytest.raises(grpc.RpcError) as exc_info:
                w2.heartbeat(victim, b"spoofed")
            assert exc_info.value.code() == grpc.StatusCode.PERMISSION_DENIED

            with pytest.raises(grpc.RpcError) as exc_info:
                w2.sync_memory(victim, [1.0] + [0.0] * 767, "stolen memory")
            assert exc_info.value.code() == grpc.StatusCode.PERMISSION_DENIED

            with pytest.raises(grpc.RpcError) as exc_info:
                w2.fetch_task(victim, wait_seconds=0)
            assert exc_info.value.code() == grpc.StatusCode.PERMISSION_DENIED

    def test_foreign_designation_registration_rejected(self, metacore, operator):
        w1 = metacore.client(metacore.certs.worker_cert, metacore.certs.worker_key)
        with w1:
            with pytest.raises(grpc.RpcError) as exc_info:
                w1.register_agent("not-my-designation")
            assert exc_info.value.code() == grpc.StatusCode.PERMISSION_DENIED

    def test_operator_cannot_heartbeat_agents(self, metacore, operator, db):
        """The operator identity is not an agent: it must not be able to
        impersonate one even though it may submit tasks."""
        with pytest.raises(grpc.RpcError) as exc_info:
            operator.heartbeat(str(uuid.uuid4()), b"x")
        assert exc_info.value.code() in (grpc.StatusCode.PERMISSION_DENIED,
                                         grpc.StatusCode.NOT_FOUND)


@pytest.mark.integration
class TestSecureByDefault:
    """Acceptance criterion 9.5 of the specification: an insecure start
    without the dev profile must be impossible. (Both services log to
    stdout, so both streams are checked.)"""

    def test_metacore_refuses_plaintext_without_dev_profile(self, metacore, metacore_bin, test_db):
        env = {
            **os.environ,
            "DB_DSN": test_db,
            "METACORE_BIND_ADDR": "127.0.0.1:50051",
            "GRPC_ENABLE_TLS": "false",
            "GRPC_TLS_CERT_PATH": "",
            "GRPC_TLS_KEY_PATH": "",
            "GRPC_ALLOW_INSECURE": "true",
            "PROFILE": "",
        }
        proc = subprocess.run([metacore_bin], env=env, capture_output=True,
                              text=True, timeout=30)
        assert proc.returncode != 0, "MetaCore must refuse to start"
        combined = proc.stdout + proc.stderr
        assert "only permitted with PROFILE=dev" in combined, combined

    def test_metacore_refuses_tls_without_ca_in_production(self, metacore, metacore_bin, certs, test_db):
        # TLS without a CA means no client verification: rejected in the
        # production profile (NFR-3).
        env = {
            **os.environ,
            "DB_DSN": test_db,
            "METACORE_BIND_ADDR": "127.0.0.1:50051",
            "GRPC_ENABLE_TLS": "true",
            "GRPC_TLS_CERT_PATH": certs.server_cert,
            "GRPC_TLS_KEY_PATH": certs.server_key,
            "GRPC_TLS_CA_PATH": "",
            "PROFILE": "",
        }
        proc = subprocess.run([metacore_bin], env=env, capture_output=True,
                              text=True, timeout=30)
        assert proc.returncode != 0
        combined = proc.stdout + proc.stderr
        assert "mTLS" in combined, combined

    def test_worker_refuses_plaintext_without_dev_profile(self, metacore, repo_root):
        env = {
            **os.environ,
            "WORKER_DESIGNATION": "worker-1",
            "WORKER_METACORE_ADDR": metacore.addr,
            "GRPC_ENABLE_TLS": "false",
            "GRPC_ALLOW_INSECURE": "true",
            "PROFILE": "",
        }
        proc = subprocess.run(
            ["python3", "worker.py"],
            cwd=os.path.join(repo_root, "python-worker"),
            env=env, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 1
        combined = proc.stdout + proc.stderr
        assert "TLS is not configured" in combined, combined
