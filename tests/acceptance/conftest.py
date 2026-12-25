import pytest

from ingestion import log_keys
from tests.test_detection import AGENT


@pytest.fixture(autouse=True)
def _agent_has_its_own_log_key(tmp_path, monkeypatch):
    registry = tmp_path / "log_keys.yaml"
    registry.write_text(
        f"schema_version: 1\nkeys: {{agent-key: {{agent_id: {AGENT}, status: active}}}}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(log_keys, "REGISTRY_PATH", registry)
    monkeypatch.setenv("TIP_LOG_KEY_ID", "agent-key")
    monkeypatch.setenv("TIP_LOG_KEY", "log-key-for-test")
