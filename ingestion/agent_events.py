# ingestion/agent_events.py
"""
AI-agent event schema (agent-1.0) and its append-only JSONL store.

Agent events live beside the CloudTrail schema rather than inside it. Every
event shares one envelope; the body depends on ``event_type``:

- ``mcp.tools.listed``  - a server's tool catalogue, each tool as a SHA-256 of
  its name, description and input schema (drift in M2 compares these).
- ``agent.tool.invoked`` - one ``tools/call`` request and its response.

Data rule: payloads are never stored. Arguments and results are kept only as
SHA-256 hashes of their canonical JSON.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "agent-1.0"
EVENT_TYPES = {"mcp.tools.listed", "agent.tool.invoked"}
OUTCOME_STATUSES = {"success", "tool_error", "rpc_error", "no_response"}

DEFAULT_EVENTS_PATH = Path(__file__).resolve().parents[1] / "data" / "agent_events.jsonl"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_json(value: Any) -> str:
    """SHA-256 of canonical JSON (sorted keys, no whitespace)."""
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def make_event(
    event_type: str,
    *,
    event_time: str,
    agent_id: str,
    server_id: str,
    session_id: str,
    execution_id: str,
    **body: Any,
) -> dict:
    """Build an envelope plus body. ``body`` keys are event-type specific."""
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "event_time": event_time,
        "observed_time": now_iso(),
        "source": {"type": "mcp_proxy", "name": server_id},
        "actor": {"type": "agent", "id": agent_id},
        "execution": {"session_id": session_id, "execution_id": execution_id},
        **body,
    }


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _nonempty_str(event: dict, *path: str) -> str:
    node: Any = event
    for key in path:
        _require(isinstance(node, dict) and key in node, f"missing {'.'.join(path)}")
        node = node[key]
    _require(isinstance(node, str) and node.strip() != "", f"{'.'.join(path)} must be a non-empty string")
    return node


def _iso(value: str, field: str) -> None:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} is not ISO-8601: {value!r}") from exc


def _hash(value: Any, field: str) -> None:
    _require(
        value is None or (isinstance(value, str) and len(value) == 64),
        f"{field} must be a SHA-256 hex digest or null",
    )


def validate_agent_event(event: dict) -> dict:
    """Return the event unchanged, or raise ValueError naming the first problem."""
    _require(isinstance(event, dict), "event must be an object")
    _require(event.get("schema_version") == SCHEMA_VERSION, f"schema_version must be {SCHEMA_VERSION}")
    _nonempty_str(event, "event_id")
    etype = _nonempty_str(event, "event_type")
    _require(etype in EVENT_TYPES, f"unknown event_type {etype!r}")
    _iso(_nonempty_str(event, "event_time"), "event_time")
    _iso(_nonempty_str(event, "observed_time"), "observed_time")
    _nonempty_str(event, "source", "name")
    _require(event["source"].get("type") == "mcp_proxy", "source.type must be mcp_proxy")
    _nonempty_str(event, "actor", "id")
    _require(event["actor"].get("type") == "agent", "actor.type must be agent")
    _nonempty_str(event, "execution", "session_id")
    _nonempty_str(event, "execution", "execution_id")

    if etype == "mcp.tools.listed":
        tools = event.get("tools")
        _require(isinstance(tools, dict), "tools must be an object of name -> hash")
        for name, digest in tools.items():
            _require(isinstance(name, str) and name, "tool names must be strings")
            _hash(digest, f"tools.{name}")
    else:
        _nonempty_str(event, "resource", "tool_name")
        outcome = event.get("outcome")
        _require(isinstance(outcome, dict), "missing outcome")
        _require(outcome.get("status") in OUTCOME_STATUSES, f"bad outcome.status {outcome.get('status')!r}")
        dur = outcome.get("duration_ms")
        _require(dur is None or (isinstance(dur, (int, float)) and dur >= 0), "bad outcome.duration_ms")
        evidence = event.get("evidence")
        _require(isinstance(evidence, dict), "missing evidence")
        _hash(evidence.get("arguments_sha256"), "evidence.arguments_sha256")
        _hash(evidence.get("result_sha256"), "evidence.result_sha256")
    return event


class EventLog:
    """Append-only JSONL writer, safe across the proxy's relay threads."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def append(self, event: dict) -> None:
        line = json.dumps(validate_agent_event(event), separators=(",", ":")) + "\n"
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line)


def load_agent_events(path: str | Path = DEFAULT_EVENTS_PATH) -> tuple[list[dict], list[dict]]:
    """Read the log. Returns (valid events, rejected rows with their reason).

    A missing file is an empty log; unreadable lines are rejected, not dropped.
    """
    path = Path(path)
    if not path.exists():
        return [], []
    valid, rejected = [], []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                valid.append(validate_agent_event(json.loads(line)))
            except (ValueError, TypeError) as exc:
                rejected.append({"line": lineno, "reason": str(exc)})
    return valid, rejected
