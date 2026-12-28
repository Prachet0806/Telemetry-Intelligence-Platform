# ingestion/agent_events.py
"""
AI-agent event schema (agent-1.0) and its append-only JSONL store.

Agent events live beside the CloudTrail schema rather than inside it. Every
event shares one envelope; the body depends on ``event_type``:

- ``mcp.tools.listed``  - a server's tool catalogue, each tool as a SHA-256 of
  its name, description and input schema (drift in M2 compares these).
- ``agent.tool.invoked`` - one ``tools/call`` request and its response.
- ``agent.session.started`` - a proxy started. Ties its host session to the agent even when no
  tool is ever called; no detector reads it.

Data rule: payloads are never stored. Arguments and results are kept only as
SHA-256 hashes of their canonical JSON.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from itertools import zip_longest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from common.env import is_development
from ingestion.log_keys import DAY_FILE, LogKey, load_log_keys

SCHEMA_VERSION = "agent-1.0"
EVENT_TYPES = {
    "mcp.tools.listed",
    "agent.tool.invoked",
    "agent.session.started",
    "trace.span",
    "proxy.message.oversize",
}
SOURCE_TYPES = {"mcp_proxy", "otel"}
SPAN_CATEGORIES = {"model_call", "cloud_api", "tool_call", "other"}
OUTCOME_STATUSES = {
    "success",
    "tool_error",
    "rpc_error",
    "no_response",
    "timeout",
    "unobserved",
}

# A folder of daily files (YYYY-MM-DD.jsonl, UTC write date), so retention can drop
# whole days. An agent's own key writes to a subfolder named after the key ID.
# A path ending in .jsonl is used as a single file instead.
DEFAULT_EVENTS_PATH = Path(__file__).resolve().parents[1] / "data" / "agent_events"


def events_path() -> str:
    """Where the agent log is: ``TIP_AGENT_EVENTS``, else the default folder."""
    return os.getenv("TIP_AGENT_EVENTS") or str(DEFAULT_EVENTS_PATH)


# What AWS accepts as both RoleSessionName and SourceIdentity.
_HOST_SESSION = re.compile(r"[\w+=,.@-]{2,64}", re.ASCII)


def is_host_session(value: str) -> bool:
    return _HOST_SESSION.fullmatch(value) is not None


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_json(value: Any) -> str:
    """SHA-256 of canonical JSON (sorted keys, no whitespace)."""
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_evidence_config() -> None:
    if not is_development():
        for name in (
            "TIP_LOG_KEY",
            "TIP_EVIDENCE_KEY",
            "TIP_EVIDENCE_KEY_ID",
            "TIP_LOG_KEY_ID",
        ):
            if not os.getenv(name, "").strip():
                raise ValueError(f"{name} is required in production")
    for name in ("TIP_EVIDENCE_KEY_ID", "TIP_LOG_KEY_ID"):
        value = os.getenv(name, "k1")
        if not 1 <= len(value) <= 64 or not all(
            c.isascii() and (c.isalnum() or c in "_-") for c in value
        ):
            raise ValueError(f"{name} must be a short alphanumeric key identifier")
    _log_keys()


def previous_log_keys() -> dict[str, str]:
    """The secrets this process needs only to verify, by key ID."""
    old = json.loads(os.getenv("TIP_PREVIOUS_LOG_KEYS", "{}"))
    if not isinstance(old, dict) or any(
        not isinstance(key, str) or not key.strip() for key in old.values()
    ):
        raise ValueError("TIP_PREVIOUS_LOG_KEYS must map key IDs to nonempty keys")
    return old


def _log_keys() -> dict[str, str]:
    old = previous_log_keys()
    active = os.getenv("TIP_LOG_KEY_ID", "k1")
    if active in old:
        raise ValueError(
            "The active TIP_LOG_KEY_ID also appears in TIP_PREVIOUS_LOG_KEYS"
        )
    return {active: os.getenv("TIP_LOG_KEY", ""), **old}


def evidence_digest(value: Any) -> tuple[str, str]:
    """(digest, method) for call arguments and results.

    Plain SHA-256 of a low-entropy value (a customer id) can be reversed by guessing, so
    with ``TIP_EVIDENCE_KEY`` set the digest is HMAC-SHA256 under that key. The method
    names the key id (``TIP_EVIDENCE_KEY_ID``): rotate by setting a new key and id; older
    events keep the id they were made with. Tool definitions stay plain SHA-256: they are
    public, and pins must be computable without the key.
    """
    import hmac

    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    key = os.getenv("TIP_EVIDENCE_KEY", "")
    if key:
        return (
            hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest(),
            f"hmac-sha256:{os.getenv('TIP_EVIDENCE_KEY_ID', 'k1')}",
        )
    return hashlib.sha256(canonical).hexdigest(), "sha256"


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

    m = re.fullmatch(
        r"[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}",
        str(value or "").strip(),
    )
    if not m or set(m.group(1)) == {"0"} or set(m.group(2)) == {"0"}:
        return None
    return m.group(1), m.group(2)


def _hex(value, n: int, field: str, optional: bool = False) -> None:
    import re

    ok = (value is None and optional) or (
        isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{n}}}", value)
    )
    _require(bool(ok), f"{field} must be {n} lowercase hex characters")


def _obj(event: dict, key: str, msg: str) -> dict:
    value = event.get(key)
    if not isinstance(value, dict):
        raise ValueError(msg)
    return value


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _nonempty_str(event: dict, *path: str) -> str:
    node: Any = event
    for key in path:
        _require(isinstance(node, dict) and key in node, f"missing {'.'.join(path)}")
        node = node[key]
    _require(
        isinstance(node, str) and node.strip() != "",
        f"{'.'.join(path)} must be a non-empty string",
    )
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

    _require(
        value is None
        or (
            isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None
        ),
        f"{field} must be a lowercase SHA-256 hex digest or null",
    )


def _duration(value: Any, field: str, optional: bool) -> None:
    import math

    ok = (value is None and optional) or (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )
    _require(ok, f"{field} must be a finite, non-negative number")


def validate_agent_event(event: dict) -> dict:
    """Return the event unchanged, or raise ValueError naming the first problem."""
    _require(isinstance(event, dict), "event must be an object")
    _require(
        event.get("schema_version") == SCHEMA_VERSION,
        f"schema_version must be {SCHEMA_VERSION}",
    )
    _nonempty_str(event, "event_id")
    etype = _nonempty_str(event, "event_type")
    _require(etype in EVENT_TYPES, f"unknown event_type {etype!r}")
    _iso(_nonempty_str(event, "event_time"), "event_time")
    _iso(_nonempty_str(event, "observed_time"), "observed_time")
    _nonempty_str(event, "source", "name")
    _require(
        event["source"].get("type") in SOURCE_TYPES,
        f"source.type must be one of {sorted(SOURCE_TYPES)}",
    )
    _nonempty_str(event, "actor", "id")
    _require(event["actor"].get("type") == "agent", "actor.type must be agent")
    client = event["actor"].get("client_name")
    _require(
        client is None or isinstance(client, str), "actor.client_name must be a string"
    )
    _nonempty_str(event, "execution", "session_id")
    _nonempty_str(event, "execution", "execution_id")
    _hex(event["execution"].get("trace_id"), 32, "execution.trace_id", optional=True)
    host = event["execution"].get("host_session")
    _require(
        host is None or (isinstance(host, str) and host.strip() != ""),
        "execution.host_session must be non-empty",
    )
    _require(
        event["execution"].get("correlation") in (None, "execution", "session"),
        "execution.correlation must be 'execution' or 'session'",
    )
    _hex(
        event["execution"].get("parent_span_id"),
        16,
        "execution.parent_span_id",
        optional=True,
    )

    if etype == "agent.session.started":
        _require(
            host is None or is_host_session(host),
            "execution.host_session is not a valid session ID",
        )
    elif etype == "proxy.message.oversize":
        msg = _obj(event, "message", "missing message")
        _require(msg.get("direction") in ("client", "server"), "bad message.direction")
        _require(
            isinstance(msg.get("bytes"), int) and isinstance(msg.get("limit"), int),
            "bad message size",
        )
    elif etype == "trace.span":
        span = _obj(event, "span", "missing span")
        _hex(span.get("trace_id"), 32, "span.trace_id")
        _hex(span.get("span_id"), 16, "span.span_id")
        _hex(span.get("parent_span_id"), 16, "span.parent_span_id", optional=True)
        _nonempty_str(event, "span", "name")
        _require(
            span.get("category") in SPAN_CATEGORIES,
            f"bad span.category {span.get('category')!r}",
        )
        _require(
            span.get("status") in ("ok", "error"),
            f"bad span.status {span.get('status')!r}",
        )
        _duration(span.get("duration_ms"), "span.duration_ms", optional=False)
        attrs = span.get("attributes", {})
        _require(
            isinstance(attrs, dict)
            and all(isinstance(v, (str, int, float, bool)) for v in attrs.values()),
            "span.attributes must map names to scalars",
        )
    elif etype == "mcp.tools.listed":
        _require(
            event.get("fingerprint_version") in (None, 1, 2),
            "fingerprint_version must be 1 or 2",
        )
        tools = _obj(event, "tools", "tools must be an object of name -> hash")
        for name, digest in tools.items():
            _require(isinstance(name, str) and name != "", "tool names must be strings")
            _hash(digest, f"tools.{name}")
    else:
        _nonempty_str(
            event, "resource", "server_id"
        )  # detection keys every call by server and tool
        _nonempty_str(event, "resource", "tool_name")
        outcome = _obj(event, "outcome", "missing outcome")
        _require(
            outcome.get("status") in OUTCOME_STATUSES,
            f"bad outcome.status {outcome.get('status')!r}",
        )
        _duration(outcome.get("duration_ms"), "outcome.duration_ms", optional=True)
        evidence = _obj(event, "evidence", "missing evidence")
        _hash(evidence.get("arguments_sha256"), "evidence.arguments_sha256")
        _hash(evidence.get("result_sha256"), "evidence.result_sha256")
        volume = evidence.get("returned_records")
        _require(
            volume is None or (type(volume) is int and 0 <= volume <= 2**31 - 1),
            "evidence.returned_records must be a nonnegative bounded integer",
        )
        method = evidence.get("digest", "sha256")
        _require(
            method == "sha256"
            or (isinstance(method, str) and method.startswith("hmac-sha256:")),
            "evidence.digest must be 'sha256' or 'hmac-sha256:<key id>'",
        )
    return event


@contextmanager
def _process_lock(lock_path: Path):
    """Exclusive lock shared by every process appending to the same log.

    Appends from two processes are not atomic on Windows (seek-to-end, then
    write), so two proxies on one file can overwrite each other's lines.
    """
    with open(lock_path, "a+b") as fh:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0)
            while True:
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:  # LK_LOCK would wait a full second after each collision
                    time.sleep(0.005)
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
    """Append-only JSONL writer, safe across threads and across processes.

    Agent events are signed with ``TIP_LOG_KEY``. ``key`` (ID, secret) and ``validate`` are for
    a log of another kind, which always writes to a folder named after its key.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        key: tuple[str, str] | None = None,
        validate: Callable[[dict], dict] = validate_agent_event,
    ):
        self.path = Path(path)
        self._key = key
        self._validate = validate
        self._registry = {} if key else load_log_keys()
        self._lock = threading.Lock()

    def _signer(self) -> tuple[str, str, LogKey | None]:
        if self._key:
            return *self._key, None
        key_id = os.getenv("TIP_LOG_KEY_ID", "k1")
        secret, entry = _log_keys()[key_id], self._registry.get(key_id)
        if entry and entry.status == "retired":
            raise ValueError(f"log key {key_id} is retired")
        if entry and entry.agent_id:
            if not secret:
                raise ValueError(f"TIP_LOG_KEY is required for log key {key_id}")
            if _is_single_file(self.path):
                raise ValueError(
                    "an agent's own log key needs a log folder, not a file"
                )
        return key_id, secret, entry

    def check_agent(self, agent_id: str) -> None:
        """Refuse a key that belongs to another agent: detection would quarantine the file."""
        key_id, _, entry = self._signer()
        if entry and entry.agent_id and entry.agent_id != agent_id:
            raise ValueError(
                f"log key {key_id} belongs to {entry.agent_id}, not {agent_id}"
            )

    def target(self) -> Path:
        if _is_single_file(self.path):
            return self.path
        key_id, _, entry = self._signer()
        own = self._key or (entry and entry.agent_id)
        folder = self.path / key_id if own else self.path
        return folder / f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"

    def append(self, event: dict) -> None:
        self.append_many((event,))

    def append_many(self, events: Iterable[dict]) -> tuple[Path, list[str]]:
        """Write the events. Returns the file and the new chain links."""
        events = list(events)
        _, key, entry = self._signer()
        if entry and entry.agent_id:
            for agent in {e["actor"]["id"] for e in events}:
                self.check_agent(agent)
        target = self.target()
        target.parent.mkdir(parents=True, exist_ok=True)
        chain = target.with_suffix(".chain")
        with self._lock, _process_lock(target.with_suffix(".lock")):
            if not target.exists() or not target.stat().st_size:
                chain.touch()  # before any data, so data without a chain is never a crash
            _recover_tail(target, [key])
            previous = _last_link(chain)
            if target.exists() and target.stat().st_size:
                with target.open("rb") as data_file, chain.open("rb") as chain_file:
                    if _chain_link(
                        _GENESIS, data_file.readline(), key
                    ) != chain_file.readline().strip().decode("ascii"):
                        raise ValueError(
                            "Log uses a different key or is damaged; rotate to a new file"
                        )
            lines, links = [], []
            for event in events:
                line = (
                    json.dumps(self._validate(event), separators=(",", ":")) + "\n"
                ).encode("utf-8")
                previous = _chain_link(previous, line, key)
                lines.append(line)
                links.append(previous.encode("ascii") + b"\n")
            # Data reaches the disk before its links: a crash can leave data without a link,
            # never a link without data, so extra links always mean the log was cut.
            _append_durably(target, lines)
            _append_durably(chain, links)
        return target, [link[:64].decode("ascii") for link in links]


# -- tamper evidence ------------------------------------------------------------------

_GENESIS = "0" * 64
_LINK_BYTES = 65  # 64 hex characters and a newline


def _append_durably(path: Path, chunks: list[bytes]) -> None:
    with path.open("ab") as f:
        f.write(b"".join(chunks))
        f.flush()
        os.fsync(f.fileno())


def _chain_link(prev: str, line: bytes, key: str) -> str:
    """Hash over the previous link and this exact line; keyed when TIP_LOG_KEY is set,
    so whoever can edit the log cannot also recompute a valid chain."""
    import hmac

    data = prev.encode("ascii") + line
    return (
        hmac.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()
        if key
        else hashlib.sha256(data).hexdigest()
    )


def _last_link(chain: Path) -> str:
    try:
        with open(chain, "rb") as f:
            f.seek(0, os.SEEK_END)
            if f.tell() < _LINK_BYTES:
                return _GENESIS
            f.seek(-_LINK_BYTES, os.SEEK_END)
            return f.read(64).decode("ascii")
    except FileNotFoundError:
        return _GENESIS


def _tail_is_linked(file: Path, chain: Path, keys: list[str]) -> bool:
    """Cheap check, reading only the end of both files: does the last link cover the last line?"""
    size = file.stat().st_size
    with file.open("rb") as data, chain.open("rb") as links:
        tail, start = b"", size
        while start and b"\n" not in tail[:-1]:
            step = min(start, 65536)
            start -= step
            data.seek(start)
            tail = data.read(step) + tail
        line = tail[tail.rfind(b"\n", 0, -1) + 1 :]
        links.seek(max(0, chain.stat().st_size - 2 * _LINK_BYTES))
        last = links.read().decode("ascii", "replace").splitlines()
    if not line or not last:
        return not line and not last
    previous = last[-2] if len(last) > 1 else _GENESIS
    return any(_chain_link(previous, line, key) == last[-1] for key in keys)


def _recover_tail(file: Path, keys: list[str]) -> Path | None:
    """Undo an append that a crash cut short. The caller holds the file's lock.

    Bytes after the last linked line move to ``<file>.torn-<time>`` and are never evidence.
    Linked lines are never removed, and anything a crash cannot explain (an edited line, extra
    links, no chain) is left alone for verification to report.
    """
    chain = file.with_suffix(".chain")
    if not file.exists() or not chain.exists():
        return None
    partial_link = chain.stat().st_size % _LINK_BYTES
    if not partial_link and _tail_is_linked(file, chain, keys):
        return None
    previous, key, end, count = _GENESIS, None, 0, 0
    with file.open("rb") as data, chain.open("rb") as links:
        for line in data:
            link = links.read(_LINK_BYTES)
            if len(link) < _LINK_BYTES:
                break
            if key is None:
                key = next(
                    (
                        k
                        for k in keys
                        if _chain_link(previous, line, k)
                        == link[:64].decode("ascii", "replace")
                    ),
                    None,
                )
                if key is None:
                    return None
            previous = _chain_link(previous, line, key)
            if link != previous.encode("ascii") + b"\n":
                return None
            end += len(line)
            count += 1
        else:
            if len(links.read(_LINK_BYTES)) == _LINK_BYTES:
                return None
        data.seek(end)
        remnant = data.read()
    torn = None
    if remnant:
        torn = file.with_name(
            f"{file.name}.torn-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}"
        )
        _append_durably(torn, [remnant])
        os.truncate(file, end)
    os.truncate(chain, count * _LINK_BYTES)
    return torn


class LogIntegrityError(ValueError):
    """The exact bytes read from the log could not be verified."""


def signed_by(file: Path, key: str) -> bool:
    """Whether this key signed the file's first line."""
    chain = file.with_suffix(".chain")
    if not chain.exists():
        return False
    with file.open("rb") as data, chain.open("rb") as links:
        line, link = data.readline(), links.readline().strip()
    return bool(line) and _chain_link(_GENESIS, line, key).encode("ascii") == link


def file_keys(
    log: str | Path, file: Path, registry: dict[str, LogKey]
) -> dict[str, str]:
    """The secrets that may have signed this file: its folder's key, or any shared one."""
    keys = _log_keys()
    if _is_single_file(Path(log)) or file.parent == Path(log):
        return {
            i: k
            for i, k in keys.items()
            if i not in registry or registry[i].agent_id is None
        }
    key_id = file.parent.name
    entry = registry.get(key_id)
    if entry is None or entry.agent_id is None:
        raise LogIntegrityError(
            f"{file.name}: {key_id} is not an agent's key in log_keys.yaml"
        )
    if not keys.get(key_id):
        raise LogIntegrityError(
            f"{file.name}: the secret of {key_id} is not in TIP_PREVIOUS_LOG_KEYS"
        )
    return {key_id: keys[key_id]}


def is_day_file(log: str | Path, file: Path) -> bool:
    """A daily file of this log, at its root or in a key's folder."""
    return Path(log) in (file.parent, file.parent.parent) and bool(
        DAY_FILE.fullmatch(file.name)
    )


def file_label(log: str | Path, file: Path) -> str:
    """How messages name a file: keys can each have a file for the same day."""
    folder = _is_single_file(Path(log)) or file.parent == Path(log)
    return file.name if folder else f"{file.parent.name}/{file.name}"


def log_identity(file: Path, trust: str) -> str:
    """Changes whenever the file, its chain or what we trust does."""
    parts = [trust]
    for path in (file, file.with_suffix(".chain")):
        try:
            st = path.stat()
        except FileNotFoundError:
            parts.append("missing")
        else:
            parts.append(
                f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"
            )
    return "|".join(parts)


def verified_lines(
    file: Path,
    trusted_head: tuple[int, str] | None = None,
    *,
    recover: bool = False,
    keys: dict[str, str] | None = None,
) -> Iterator[tuple[int, bytes, str]]:
    """Stream the bytes checked against the chain while excluding concurrent writers.

    ``recover`` first sets aside an append that a crash cut short. ``keys`` are the only ones
    accepted; without it, every configured key is.
    """
    secrets = list((_log_keys() if keys is None else keys).values())
    chain = file.with_suffix(".chain")
    with _process_lock(file.with_suffix(".lock")):
        if recover:
            _recover_tail(file, secrets)
        yield from _verified_lines(file, chain, secrets, trusted_head)


def _verified_lines(
    file: Path, chain: Path, keys: list[str], trusted_head: tuple[int, str] | None
) -> Iterator[tuple[int, bytes, str]]:
    with file.open("rb") as data:
        if not chain.exists():
            if trusted_head or data.read(1):
                raise LogIntegrityError(f"{file.name}: no hash chain")
            return
        with chain.open("rb") as links:
            previous = _GENESIS
            key = ""
            n = 0
            for n, (line, link) in enumerate(zip_longest(data, links), 1):
                if line is None:
                    raise LogIntegrityError(
                        f"{file.name}: chain has extra links (log truncated)"
                    )
                if link is None:
                    raise LogIntegrityError(
                        f"{file.name}: line {n} onwards has no hash chain (an append was cut short)"
                    )
                expected = link.rstrip(b"\n")
                if n == 1:
                    key = next(
                        (
                            candidate
                            for candidate in keys
                            if _chain_link(previous, line, candidate).encode("ascii")
                            == expected
                        ),
                        "",
                    )
                    if key not in keys:
                        raise LogIntegrityError(
                            f"{file.name}: line 1 does not match its hash chain or a configured key"
                        )
                previous = _chain_link(previous, line, key)
                if previous.encode("ascii") != expected:
                    raise LogIntegrityError(
                        f"{file.name}: line {n} does not match its hash chain"
                    )
                if (
                    trusted_head
                    and n == trusted_head[0]
                    and previous != trusted_head[1]
                ):
                    raise LogIntegrityError(
                        f"{file.name}: verified history differs from the trusted checkpoint"
                    )
                yield n, line, previous
            if trusted_head and n < trusted_head[0]:
                raise LogIntegrityError(
                    f"{file.name}: verified history differs from the trusted checkpoint"
                )


def verify_log(path: str | Path = DEFAULT_EVENTS_PATH) -> list[str]:
    """Report chain problems without loading the complete log into memory."""
    problems = []
    registry = load_log_keys()
    for file in log_files(path):
        try:
            for _ in verified_lines(file, keys=file_keys(path, file, registry)):
                pass
        except (LogIntegrityError, OSError) as exc:
            problems.append(str(exc))
    return problems


def log_files(path: str | Path = DEFAULT_EVENTS_PATH) -> list[Path]:
    """The JSONL files behind a log path, oldest first."""
    path = Path(path)
    if _is_single_file(path):
        return [path] if path.is_file() else []
    if not path.is_dir():
        return []
    return sorted(
        [*path.glob("*.jsonl"), *path.glob("*/*.jsonl")],
        key=lambda f: (f.name, str(f)),
    )


def torn_tails(path: str | Path = DEFAULT_EVENTS_PATH) -> list[Path]:
    """Unfinished appends set aside by ``_recover_tail``."""
    path = Path(path)
    if _is_single_file(path):
        return sorted(path.parent.glob(f"{path.name}.torn-*"))
    return sorted([*path.glob("*.jsonl.torn-*"), *path.glob("*/*.jsonl.torn-*")])


def log_file_key(path: str | Path, file: Path) -> str:
    """How the database names one file of a log."""
    return json.dumps([str(Path(path).resolve()), str(file.resolve())])


def load_agent_events(
    path: str | Path = DEFAULT_EVENTS_PATH,
) -> tuple[list[dict], list[dict]]:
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
                    rejected.append(
                        {"file": file.name, "line": lineno, "reason": str(exc)}
                    )
    return valid, rejected


if __name__ == "__main__":
    import sys

    target = sys.argv[2] if len(sys.argv) > 2 else events_path()
    if sys.argv[1:2] != ["verify"]:
        print(
            "usage: python -m ingestion.agent_events verify [log path]", file=sys.stderr
        )
        sys.exit(2)
    found = verify_log(target)
    print(
        "\n".join(found)
        if found
        else f"[INTEGRITY] {target}: every hash chain verifies"
    )
    sys.exit(1 if found else 0)
