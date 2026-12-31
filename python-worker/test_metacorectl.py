"""metacorectl CLI tests (FR-9): command wiring against a mocked client."""

import json
import os
import unittest
from unittest.mock import MagicMock, patch

import metacore_a2a_pb2 as pb2
import metacorectl


def run_cli(argv):
    """Runs the CLI with a mocked client; returns captured stdout lines."""
    with patch.object(metacorectl, "MetaCoreClient") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value = client
        client.__enter__ = MagicMock(return_value=client)
        client.__exit__ = MagicMock(return_value=False)
        client.register_agent.return_value = pb2.AgentID(agent_id="agent-uuid", status="ACTIVE")
        client.enqueue_task.return_value = pb2.TaskAck(accepted=True, task_id="task-uuid")
        client.verify_state.return_value = pb2.VerificationResponse(valid=True, resolution="MATCH")
        client.search_memory.return_value = pb2.MemoryMatches(
            matches=[pb2.MemoryMatch(memory_id="m-1", agent_id="agent-uuid", similarity=0.5, context="ctx")]
        )

        with patch("sys.argv", ["metacorectl"] + argv), patch("sys.stdout") as out:
            out.write = MagicMock()
            metacorectl.main()
        return client, [call.args[0] for call in out.write.call_args_list if call.args]


class TestMetacoreCtl(unittest.TestCase):
    def test_register(self):
        client, out = run_cli(["--insecure", "register", "--designation", "worker-1", "--role", "executor"])
        client.register_agent.assert_called_once_with("worker-1", role="executor")
        self.assertIn("agent_id", out[0])

    def test_enqueue(self):
        client, out = run_cli(
            [
                "--insecure",
                "enqueue",
                "https://example.com/api",
                "--method",
                "POST",
                "--header",
                "X-A: 1",
                "--timeout",
                "10",
            ]
        )
        client.enqueue_task.assert_called_once_with(
            "https://example.com/api", method="POST", headers={"X-A": "1"}, timeout_s=10
        )
        payload = json.loads(out[0])
        self.assertIn("task_id", payload)

    def test_search_random_vector(self):
        client, out = run_cli(["--insecure", "search", "--random-vector", "--top-k", "3"])
        args, kwargs = client.search_memory.call_args
        self.assertEqual(kwargs.get("top_k"), 3)
        self.assertEqual(len(args[0]), 768)

    def test_search_vector_file(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([0.5] * 768, fh)
            path = fh.name
        try:
            client, out = run_cli(["--insecure", "search", "--vector-file", path])
            args, kwargs = client.search_memory.call_args
            self.assertEqual(args[0], [0.5] * 768)
        finally:
            os.unlink(path)

    def test_verify_with_hash_string(self):
        client, out = run_cli(["--insecure", "verify", "--agent-id", "uuid-1", "--state-hash", "abc"])
        client.verify_state.assert_called_once_with("uuid-1", b"abc")
        self.assertIn("resolution", out[0])

    def test_verify_requires_exactly_one_hash_source(self):
        with self.assertRaises(SystemExit):
            run_cli(
                ["--insecure", "verify", "--agent-id", "u", "--state-hash", "a", "--state-hash-file", "b"]
            )

    def test_search_requires_vector_source(self):
        with self.assertRaises(SystemExit):
            run_cli(["--insecure", "search"])

    def test_client_construction_from_flags(self):
        with patch.object(metacorectl, "MetaCoreClient") as mock_client_cls:
            client = MagicMock()
            mock_client_cls.return_value = client
            client.__enter__ = MagicMock(return_value=client)
            client.__exit__ = MagicMock(return_value=False)
            client.verify_state.return_value = pb2.VerificationResponse(valid=True, resolution="MATCH")
            with patch(
                "sys.argv",
                [
                    "metacorectl",
                    "--target",
                    "metacore:50051",
                    "--cert",
                    "c.pem",
                    "--key",
                    "k.pem",
                    "--ca",
                    "a.pem",
                    "verify",
                    "--agent-id",
                    "u",
                    "--state-hash",
                    "h",
                ],
            ):
                metacorectl.main()
        mock_client_cls.assert_called_once_with(
            address="metacore:50051",
            tls_enabled=True,
            cert_path="c.pem",
            key_path="k.pem",
            ca_path="a.pem",
            timeout_s=15.0,
        )


if __name__ == "__main__":
    unittest.main()
