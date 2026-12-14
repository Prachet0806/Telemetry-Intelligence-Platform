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
import os
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "agent-1.0"
EVENT_TYPES = {"mcp.tools.listed", "agent.tool.invoked", "trace.span"}
SOURCE_TYPES = {"mcp_proxy", "otel"}
SPAN_CATEGORIES = {"model_call", "cloud_api", "tool_call", "other"}
OUTCOME_STATUSES = {"success", "tool_error", "rpc_error", "no_response"}

# A folder of daily files (YYYY-MM-DD.jsonl, UTC write date), so retention can drop
# whole days. A path ending in .jsonl is used as a single file instead.
DEFAULT_EVENTS_PATH = Path(__file__).resolve().parents[1] / "data" / "agent_events"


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
    source_type: str = "mcp_proxy",
    **body: Any,
) -> dict:
    """Build an envelope plus body. ``body`` keys are event-type specific."""
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "event_time": event_time,
        "observed_time": now_iso(),
        "source": {"type": source_type, "name": server_id},
        "actor": {"type": "agent", "id": agent_id},
        "execution": {"session_id": session_id, "execution_id": execution_id},
        **body,
    }


def parse_traceparent(value) -> tuple[str, str] | None:
    """(trace_id, span_id) from a W3C traceparent header value, or None if malformed."""
    import re

    m = re.fullmatch(r"[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}", str(value or "").strip())
    if not m or set(m.group(1)) == {"0"} or set(m.group(2)) == {"0"}:
        return None
    return m.group(1), m.group(2)


def _hex(value, n: int, field: str, optional: bool = False) -> None:
    import re

    ok = (value is None and optional) or (isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{n}}}", value))
    _require(bool(ok), f"{field} must be {n} lowercase hex characters")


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
    """ISO-8601 with an explicit offset: detection compares times across sources."""
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} is not ISO-8601: {value!r}") from exc
    _require(t.tzinfo is not None, f"{field} must include a timezone offset: {value!r}")


def _hash(value: Any, field: str) -> None:
    import re

    _require(value is None or (isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None),
             f"{field} must be a lowercase SHA-256 hex digest or null")


def _duration(value: Any, field: str, optional: bool) -> None:
    import math

    ok = (value is None and optional) or (
        isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0)
    _require(ok, f"{field} must be a finite, non-negative number")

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
    _require(event["source"].get("type") in SOURCE_TYPES, f"source.type must be one of {sorted(SOURCE_TYPES)}")
    _nonempty_str(event, "actor", "id")
    _require(event["actor"].get("type") == "agent", "actor.type must be agent")
    client = event["actor"].get("client_name")
    _require(client is None or isinstance(client, str), "actor.client_name must be a string")
    _nonempty_str(event, "execution", "session_id")
    _nonempty_str(event, "execution", "execution_id")
    _hex(event["execution"].get("trace_id"), 32, "execution.trace_id", optional=True)
    host = event["execution"].get("host_session")
    _require(host is None or (isinstance(host, str) and host.strip() != ""), "execution.host_session must be non-empty")
    _require(event["execution"].get("correlation") in (None, "execution", "session"),
             "execution.correlation must be 'execution' or 'session'")
    _hex(event["execution"].get("parent_span_id"), 16, "execution.parent_span_id", optional=True)

    if etype == "trace.span":
        span = event.get("span")
        _require(isinstance(span, dict), "missing span")
        _hex(span.get("trace_id"), 32, "span.trace_id")
        _hex(span.get("span_id"), 16, "span.span_id")
        _hex(span.get("parent_span_id"), 16, "span.parent_span_id", optional=True)
        _nonempty_str(event, "span", "name")
        _require(span.get("category") in SPAN_CATEGORIES, f"bad span.category {span.get('category')!r}")
        _require(span.get("status") in ("ok", "error"), f"bad span.status {span.get('status')!r}")
        _duration(span.get("duration_ms"), "span.duration_ms", optional=False)
        attrs = span.get("attributes", {})
        _require(isinstance(attrs, dict) and all(isinstance(v, (str, int, float, bool)) for v in attrs.values()),
                 "span.attributes must map names to scalars")
    elif etype == "mcp.tools.listed":
        _require(event.get("fingerprint_version") in (None, 1, 2), "fingerprint_version must be 1 or 2")
        tools = event.get("tools")
        _require(isinstance(tools, dict), "tools must be an object of name -> hash")
        for name, digest in tools.items():
            _require(isinstance(name, str) and name, "tool names must be strings")
            _hash(digest, f"tools.{name}")
    else:
        _nonempty_str(event, "resource", "server_id")  # detection keys every call by server and tool
        _nonempty_str(event, "resource", "tool_name")
        outcome = event.get("outcome")
        _require(isinstance(outcome, dict), "missing outcome")
        _require(outcome.get("status") in OUTCOME_STATUSES, f"bad outcome.status {outcome.get('status')!r}")
        _duration(outcome.get("duration_ms"), "outcome.duration_ms", optional=True)
        evidence = event.get("evidence")
        _require(isinstance(evidence, dict), "missing evidence")
        _hash(evidence.get("arguments_sha256"), "evidence.arguments_sha256")
        _hash(evidence.get("result_sha256"), "evidence.result_sha256")
    return event


@contextmanager
def _process_lock(lock_path: Path):
    """Exclusive lock shared by every process appending to the same log.

    Appends from two processes are not atomic on Windows (seek-to-end, then
    write), so two proxies on one file can overwrite each other's lines.
    """
    with open(lock_path, "a+b") as fh:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            while True:
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:  # LK_LOCK gives up after ~10 s; keep waiting
                    continue
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)


def _is_single_file(path: Path) -> bool:
    return path.suffix == ".jsonl"


class EventLog:
    """Append-only JSONL writer, safe across threads and across processes."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        (self.path.parent if _is_single_file(self.path) else self.path).mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def target(self) -> Path:
        if _is_single_file(self.path):
            return self.path
        return self.path / f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"

    def append(self, event: dict) -> None:
        line = json.dumps(validate_agent_event(event), separators=(",", ":")) + "\n"
        target = self.target()
        with self._lock, _process_lock(target.with_suffix(".lock")), open(target, "a", encoding="utf-8") as f:
            f.write(line)


def log_files(path: str | Path = DEFAULT_EVENTS_PATH) -> list[Path]:
    """The JSONL files behind a log path, oldest first."""
    path = Path(path)
    if _is_single_file(path):
        return [path] if path.is_file() else []
    return sorted(path.glob("*.jsonl")) if path.is_dir() else []


def load_agent_events(path: str | Path = DEFAULT_EVENTS_PATH) -> tuple[list[dict], list[dict]]:
    """Read the log. Returns (valid events, rejected rows with their reason).

    A missing log is empty; unreadable lines are rejected, not dropped.
    """
    valid, rejected = [], []
    for file in log_files(path):
        with open(file, encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    valid.append(validate_agent_event(json.loads(line)))
                except (ValueError, TypeError) as exc:
                    rejected.append({"file": file.name, "line": lineno, "reason": str(exc)})
    return valid, rejected
