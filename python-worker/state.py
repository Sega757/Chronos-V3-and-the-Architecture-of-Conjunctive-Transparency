"""Worker local state persistence (agent identity across restarts)."""

import json
import os
import tempfile


def load_agent_id(path):
    """Returns the persisted agent_id or None."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        agent_id = data.get("agent_id")
        return agent_id if isinstance(agent_id, str) and agent_id else None
    except (OSError, ValueError):
        return None


def save_agent_id(path, agent_id):
    """Atomically persists the agent_id (tmp file + rename)."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".agent_state_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"agent_id": agent_id}, fh)
        os.replace(tmp_path, path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
