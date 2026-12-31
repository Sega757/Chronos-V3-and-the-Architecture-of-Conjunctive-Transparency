"""MetaCoreClient and relay servicer tests (FR-1, FR-3.4)."""

import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import grpc

import metacore_a2a_pb2 as pb2
from metacore_client import MetaCoreClient, MetaCoreRelayServicer


def rpc_error(code=grpc.StatusCode.UNAVAILABLE, details="boom"):
    err = grpc.RpcError()
    err.code = lambda: code
    err.details = lambda: details
    return err


class FakeStub:
    """Records calls; can be primed to fail N times with specific codes."""

    def __init__(self, failures=(), method="Heartbeat"):
        self.failures = list(failures)
        self.method_name = method
        self.calls = []

    def __getattr__(self, name):
        def call(request, timeout=None, metadata=None):
            self.calls.append((name, request, timeout, metadata))
            if self.failures:
                failure = self.failures.pop(0)
                if failure is not None:
                    raise failure
            return pb2.HeartbeatResponse(ok=True)

        return call


class TestMetaCoreClient(unittest.TestCase):
    def test_construction_is_side_effect_free(self):
        # Lazy channel: no files are read, no channel is created (safe to
        # embed in servicers — see the relay tests).
        client = MetaCoreClient(
            address="metacore:50051",
            tls_enabled=True,
            cert_path="/nonexistent/cert.pem",
            key_path="/nonexistent/key.pem",
        )
        self.assertIsNone(client._stub)

    def test_from_env_requires_tls_or_dev_optin(self):
        env = {"GRPC_ENABLE_TLS": "false"}
        with patch.dict(os.environ, env, clear=False):
            with patch.dict(os.environ, {"GRPC_ALLOW_INSECURE": "false", "PROFILE": ""}):
                with self.assertRaises(RuntimeError) as ctx:
                    MetaCoreClient.from_env()
                self.assertIn("TLS is not configured", str(ctx.exception))

        with patch.dict(
            os.environ,
            {
                "GRPC_ENABLE_TLS": "false",
                "GRPC_ALLOW_INSECURE": "true",
                "PROFILE": "dev",
            },
        ):
            client = MetaCoreClient.from_env()  # explicit double opt-in: allowed
            self.assertEqual(client._address, "127.0.0.1:50051")

    def test_retry_on_unavailable_then_success(self):
        client = MetaCoreClient()
        stub = FakeStub(failures=[rpc_error(), rpc_error()])  # two failures, then OK
        client._stub = stub
        resp = client._call("Heartbeat", pb2.HeartbeatRequest(agent_id="a"))
        self.assertTrue(resp.ok)
        self.assertEqual(len(stub.calls), 3)

    def test_no_retry_on_fatal_codes(self):
        client = MetaCoreClient()
        stub = FakeStub(failures=[rpc_error(grpc.StatusCode.PERMISSION_DENIED)])
        client._stub = stub
        with self.assertRaises(grpc.RpcError):
            client._call("Heartbeat", pb2.HeartbeatRequest(agent_id="a"))
        self.assertEqual(len(stub.calls), 1)

    def test_retry_budget_is_bounded(self):
        client = MetaCoreClient()
        stub = FakeStub(failures=[rpc_error(), rpc_error(), rpc_error(), rpc_error()])
        client._stub = stub
        with self.assertRaises(grpc.RpcError):
            client._call("Heartbeat", pb2.HeartbeatRequest(agent_id="a"))
        self.assertEqual(len(stub.calls), 3)  # MAX_ATTEMPTS

    def test_api_key_metadata_attached(self):
        client = MetaCoreClient(api_key="s3cret")
        stub = FakeStub()
        client._stub = stub
        client._call("Heartbeat", pb2.HeartbeatRequest(agent_id="a"))
        _name, _req, _timeout, metadata = stub.calls[0]
        self.assertEqual(metadata, (("x-metacore-agent-api-key", "s3cret"),))

    def test_fetch_task_deadline_exceeds_wait_window(self):
        client = MetaCoreClient()
        stub = FakeStub()
        client._stub = stub
        client.fetch_task("agent", wait_seconds=25)
        _name, _req, timeout, _meta = stub.calls[0]
        self.assertGreaterEqual(timeout, 25 + 10)

    def test_insecure_channel_built_lazily(self):
        client = MetaCoreClient(address="metacore:50051")
        with patch("grpc.insecure_channel") as mock_channel:
            stub = client.stub  # first access builds the channel
        mock_channel.assert_called_once_with("metacore:50051")
        self.assertIsNotNone(stub)

    def test_secure_channel_built_lazily_with_cert_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = os.path.join(tmp, "worker.pem")
            key = os.path.join(tmp, "worker.key")
            ca = os.path.join(tmp, "ca.pem")
            for path, content in ((cert, b"CERT"), (key, b"KEY"), (ca, b"CA")):
                with open(path, "wb") as fh:
                    fh.write(content)
            client = MetaCoreClient(
                address="metacore:50051",
                tls_enabled=True,
                cert_path=cert,
                key_path=key,
                ca_path=ca,
            )
            with (
                patch("grpc.secure_channel") as mock_channel,
                patch("grpc.ssl_channel_credentials") as mock_creds,
            ):
                mock_creds.return_value = object()
                _ = client.stub
            mock_creds.assert_called_once_with(
                root_certificates=b"CA", private_key=b"KEY", certificate_chain=b"CERT"
            )
            mock_channel.assert_called_once_with("metacore:50051", mock_creds.return_value)

    def test_close_resets_channel(self):
        client = MetaCoreClient()
        with patch("grpc.insecure_channel") as mock_channel:
            mock_channel.return_value = Mock()
            _ = client.stub
            client.close()
        self.assertIsNone(client._stub)
        self.assertIsNone(client._channel)

    def test_missing_cert_file_raises_at_channel_build(self):
        client = MetaCoreClient(
            address="metacore:50051",
            tls_enabled=True,
            cert_path="/nonexistent/c.pem",
            key_path="/nonexistent/k.pem",
        )
        with self.assertRaises(OSError):
            _ = client.stub


class FakeContext:
    def __init__(self):
        self.aborted = None

    def abort(self, code, details):
        self.aborted = (code, details)
        raise grpc.RpcError()


class RecordingClient:
    """A MetaCoreClient stand-in recording every swarm call."""

    def __init__(self, fail_with=None):
        self.calls = []
        self.fail_with = fail_with
        self.responses = {
            "register_agent": pb2.AgentID(agent_id="agent-uuid", status="ACTIVE"),
            "heartbeat": pb2.HeartbeatResponse(ok=True),
            "verify_state": pb2.VerificationResponse(valid=False, resolution="MISMATCH"),
            "sync_memory": pb2.SyncResult(success=True, memory_id="mem-1"),
            "search_memory": pb2.MemoryMatches(
                matches=[pb2.MemoryMatch(memory_id="m", agent_id="a", similarity=1.0, context="c")]
            ),
            "fetch_task": pb2.Task(task_id="t-1", url="https://example.com", method="GET"),
            "report_task_result": pb2.Ack(accepted=True),
            "enqueue_task": pb2.TaskAck(accepted=True, task_id="t-2"),
        }

    def __getattr__(self, name):
        if name not in self.responses:
            raise AttributeError(name)

        def call(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            if self.fail_with is not None:
                raise self.fail_with
            return self.responses[name]

        return call


class TestRelayServicer(unittest.TestCase):
    def test_relay_forwards_all_rpcs(self):
        client = RecordingClient()
        relay = MetaCoreRelayServicer(client)
        ctx = FakeContext()

        self.assertEqual(
            relay.RegisterAgent(pb2.AgentRegistration(designation="w1"), ctx).agent_id,
            "agent-uuid",
        )
        self.assertTrue(relay.Heartbeat(pb2.HeartbeatRequest(agent_id="a"), ctx).ok)
        self.assertFalse(relay.VerifyState(pb2.VerificationRequest(agent_id="a"), ctx).valid)
        self.assertTrue(relay.SyncMemory(pb2.MemoryPayload(agent_id="a", vector=[0.1]), ctx).success)
        self.assertEqual(
            relay.SearchMemory(pb2.MemoryQuery(vector=[0.1]), ctx).matches[0].memory_id,
            "m",
        )
        self.assertEqual(relay.FetchTask(pb2.TaskRequest(agent_id="a"), ctx).task_id, "t-1")
        self.assertTrue(relay.ReportTaskResult(pb2.TaskResult(task_id="t-1"), ctx).accepted)
        self.assertTrue(relay.EnqueueTask(pb2.Task(url="https://example.com"), ctx).accepted)

        forwarded = sorted(name for name, _a, _kw in client.calls)
        self.assertEqual(
            forwarded,
            [
                "enqueue_task",
                "fetch_task",
                "heartbeat",
                "register_agent",
                "report_task_result",
                "search_memory",
                "sync_memory",
                "verify_state",
            ],
        )

    def test_relay_forwards_fencing_token(self):
        client = RecordingClient()
        relay = MetaCoreRelayServicer(client)
        ctx = FakeContext()
        relay.ReportTaskResult(pb2.TaskResult(task_id="t-9", http_status=200, duration_ms=7, attempt=3), ctx)
        name, args, kwargs = client.calls[-1]
        self.assertEqual(name, "report_task_result")
        self.assertEqual(kwargs.get("attempt"), 3)
        self.assertEqual(args[0], "t-9")

    def test_relay_propagates_errors(self):
        client = RecordingClient(fail_with=rpc_error(grpc.StatusCode.UNAVAILABLE, "down"))
        relay = MetaCoreRelayServicer(client)
        ctx = FakeContext()
        with self.assertRaises(grpc.RpcError):
            relay.Heartbeat(pb2.HeartbeatRequest(agent_id="a"), ctx)
        self.assertEqual(ctx.aborted[0], grpc.StatusCode.UNAVAILABLE)
        self.assertEqual(ctx.aborted[1], "down")


if __name__ == "__main__":
    unittest.main()
