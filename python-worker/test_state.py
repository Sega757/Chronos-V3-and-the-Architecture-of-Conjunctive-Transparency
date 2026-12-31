"""Worker state persistence tests."""

import os
import tempfile
import unittest

import state


class TestAgentState(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "nested", "agent_state.json")
            self.assertIsNone(state.load_agent_id(path))
            state.save_agent_id(path, "uuid-123")
            self.assertEqual(state.load_agent_id(path), "uuid-123")

    def test_corrupted_file_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "agent_state.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertIsNone(state.load_agent_id(path))

    def test_empty_agent_id_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "agent_state.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('{"agent_id": ""}')
            self.assertIsNone(state.load_agent_id(path))


if __name__ == "__main__":
    unittest.main()
