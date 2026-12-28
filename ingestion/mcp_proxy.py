# ingestion/mcp_proxy.py
"""
Observe-only proxy between an MCP client (the agent) and one MCP server.

    # stdio: the proxy starts the server
    python -m ingestion.mcp_proxy --server-id customer-db --agent-id support-agent-01 \
        [--log data/agent_events] -- python demo/mcp_servers/customer_db.py

    # Streamable HTTP: point the agent at the proxy instead of the server
    python -m ingestion.mcp_proxy --server-id crm --agent-id support-agent-01 \
        --http-upstream https://crm.example/mcp [--listen 127.0.0.1:8765]

Every byte is relayed unchanged in both directions. Alongside, the proxy parses
the JSON-RPC messages (stdio lines, HTTP bodies, or server-sent events) and
appends agent-1.0 events:

- proxy start               -> ``agent.session.started``, so a launch with no tool calls is known
- ``tools/list`` responses  -> ``mcp.tools.listed`` with a hash per tool
- ``tools/call`` round trip -> ``agent.tool.invoked`` with outcome, duration and
  argument/result hashes (never the payloads)

It never blocks, rewrites or delays traffic beyond the relay itself; if
observation fails, relaying continues. Enforcement belongs elsewhere.

Agent identity comes only from the operator: ``--agent-id`` or ``TIP_AGENT_ID``
(required). The name the client reports about itself (``clientInfo.name``) is
untrusted and kept separately as ``actor.client_name``. Execution identity: a call's
``params._meta.executionId`` when the client sends one, else its W3C trace id
(``params._meta.traceparent`` or the HTTP ``traceparent`` header), else the proxy
session. The trace id is recorded either way, so tool calls line up with the
agent's model-call and cloud-API spans (see ingestion/otel_import.py).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import IO, Any, Callable
from urllib.parse import urlsplit

from common.env import is_development
from detection.blueprints import load_tool_classes

from ingestion.agent_events import (
    events_path,
    EventLog,
    evidence_digest,
    is_host_session,
    make_event,
    now_iso,
    parse_traceparent,
    sha256_json,
    validate_evidence_config,
)


FINGERPRINT_VERSION = (
    2  # 1: name, description, inputSchema. 2: adds outputSchema and annotations.
)


def tool_fingerprint(tool: dict) -> str:
    """Hash of every security-relevant part of a tool definition; any change is drift.

    Annotations say whether a tool is read-only, destructive or open-world, and the
    output schema shapes what the model receives, so both are covered. Canonical JSON
    (sorted keys) makes key order irrelevant.
    """
    return sha256_json(
        {
            k: tool.get(k)
            for k in (
                "name",
                "description",
                "inputSchema",
                "outputSchema",
                "annotations",
            )
        }
    )


def _returned_records(result: Any) -> int | None:
    """Recognize explicit record arrays without retaining their contents."""
    if isinstance(result, list):
        return len(result)
    if not isinstance(result, dict):
        return None
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        structured = structured.get("records", structured.get("result"))
    if isinstance(structured, list):
        return len(structured)
    content = result.get("content")
    if (
        isinstance(content, list)
        and content
        and all(
            isinstance(part, dict)
            and part.get("type") == "text"
            and isinstance(part.get("text"), str)
            for part in content
        )
    ):
        try:
            values = [json.loads(part["text"]) for part in content]
        except ValueError:
            return None
        if len(values) == 1 and isinstance(values[0], list):
            return len(values[0])
    return None


def _rpc_id(msg: dict) -> tuple[type, Any] | None:
    rid = msg.get("id")
    return (type(rid), rid) if type(rid) in (str, int, float) else None


class Observer:
    """Turns JSON-RPC messages into agent events. Holds no stream handles."""

    def __init__(
        self,
        log: EventLog,
        server_id: str,
        agent_id: str,
        clock: Callable[[], str] = now_iso,
        host_session: str | None = None,
        *,
        pending_limit: int = 256,
        timeout_seconds: float = 300,
        tool_classes: dict | None = None,
    ):
        if not agent_id:
            raise ValueError(
                "agent_id is required: identity must come from configuration, not the client"
            )
        self.log = log
        self.clock = (
            clock  # event_time source; the scenario harness passes a simulated clock
        )
        self.server_id = server_id
        self.agent_id = agent_id
        self.session_id = str(uuid.uuid4())
        # Set by whoever launches the agent's proxies (never by the model): groups this proxy
        # with the agent's other proxies, so one task can span servers.
        self.host_session = host_session
        self.server_name: str | None = None
        self.client_name: str | None = None  # self-reported by the client: untrusted
        self._pending: dict[
            tuple[type, Any] | None, dict
        ] = {}  # request id -> call context
        self._lock = threading.Lock()
        self.pending_limit = pending_limit
        self.timeout_seconds = timeout_seconds
        self.tool_classes = (
            load_tool_classes() if tool_classes is None else tool_classes
        )

    def http_session(self) -> Observer:
        return Observer(
            self.log,
            self.server_id,
            self.agent_id,
            self.clock,
            host_session=self.host_session,
            pending_limit=self.pending_limit,
            timeout_seconds=self.timeout_seconds,
            tool_classes=self.tool_classes,
        )

    def started(self) -> None:
        """Once per proxy process: ties the host session to this agent before any tool call."""
        self._emit(
            "agent.session.started",
            event_time=self.clock(),
            execution_id=self.session_id,
        )

    def expire(self) -> None:
        cutoff = time.perf_counter() - self.timeout_seconds
        with self._lock:
            expired = [
                self._pending.pop(rid)
                for rid, call in list(self._pending.items())
                if call["started"] <= cutoff
            ]
        for call in expired:
            if call["method"] == "tools/call":
                self._safe(self._record_call, call, None, "timeout")

    # -- helpers ---------------------------------------------------------------
    def _emit(
        self,
        event_type: str,
        *,
        event_time: str,
        execution_id: str,
        trace=None,
        correlation: str = "session",
        **body,
    ) -> None:
        event = make_event(
            event_type,
            event_time=event_time,
            agent_id=self.agent_id,
            server_id=self.server_id,
            session_id=self.session_id,
            execution_id=execution_id,
            **body,
        )
        if self.client_name:
            event["actor"]["client_name"] = self.client_name[:256]
        if (
            trace
        ):  # W3C trace context: links this call to the agent's model and cloud spans
            event["execution"]["trace_id"], event["execution"]["parent_span_id"] = trace
        if self.host_session:
            event["execution"]["host_session"] = self.host_session
        # "execution": the client named the task (executionId or trace); "session": it did not,
        # so the whole proxy session is the only correlation available.
        event["execution"]["correlation"] = correlation
        self.log.append(event)

    @staticmethod
    def _messages(line: bytes) -> list[dict]:
        try:
            msg = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            return []
        msgs = msg if isinstance(msg, list) else [msg]
        return [m for m in msgs if isinstance(m, dict)]

    # -- client -> server ------------------------------------------------------
    def client_line(self, line: bytes, traceparent: str | None = None) -> dict:
        """``traceparent``: the HTTP header, when the transport has one; a message's own
        ``params._meta.traceparent`` takes precedence."""
        self.expire()
        registered = {}
        for msg in self._messages(line):
            method, params, rid = (
                msg.get("method"),
                msg.get("params") or {},
                _rpc_id(msg),
            )
            if not isinstance(params, dict):
                params = {}
            if method == "initialize":
                info = params.get("clientInfo") or {}
                name = info.get("name") if isinstance(info, dict) else None
                self.client_name = name[:256] if isinstance(name, str) else None
            if rid is None or method not in ("tools/list", "tools/call"):
                continue
            meta: dict = (
                params["_meta"] if isinstance(params.get("_meta"), dict) else {}
            )
            trace = parse_traceparent(meta.get("traceparent") or traceparent)
            execution_id = (
                (
                    meta.get("executionId")
                    if isinstance(meta.get("executionId"), str)
                    else None
                )
                or (trace[0] if trace else None)
                or self.session_id
            )
            call = {
                "method": method,
                "tool_name": params["name"][:256]
                if isinstance(params.get("name"), str)
                else None,
                "arguments": evidence_digest(params.get("arguments") or {}),
                "execution_id": execution_id[:256],
                "correlation": "session"
                if execution_id == self.session_id
                else "execution",
                "trace": trace,
                "event_time": self.clock(),
                "started": time.perf_counter(),
            }
            with self._lock:
                dropped = self._pending.pop(rid, None)
                if dropped is None and len(self._pending) < self.pending_limit:
                    self._pending[rid] = registered[rid] = call
                    continue
            # Ambiguous IDs and capacity overflow are recorded without leaking pending state.
            for lost in (dropped, call):
                if lost is not None and lost["method"] == "tools/call":
                    self._safe(self._record_call, lost, None, "unobserved")
        return registered

    # -- server -> client ------------------------------------------------------
    def server_line(self, line: bytes, registered: dict | None = None) -> None:
        self.expire()
        for msg in self._messages(line):
            if "method" in msg:  # server-initiated request/notification, not a response
                continue
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("serverInfo"), dict):
                name = result["serverInfo"].get("name")
                self.server_name = name[:256] if isinstance(name, str) else None
            rid = _rpc_id(msg)
            with self._lock:
                call = self._pending.get(rid)
                if call is not None and (
                    registered is None or registered.get(rid) is call
                ):
                    del self._pending[rid]
                else:
                    call = None
            if call is None:
                continue
            if call["method"] == "tools/list":
                self._record_list(call, result)
            else:
                self._record_call(call, msg)

    def _record_list(self, call: dict, result: Any) -> None:
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            return
        self._emit(
            "mcp.tools.listed",
            event_time=call["event_time"],
            execution_id=call["execution_id"],
            trace=call.get("trace"),
            correlation=call.get("correlation", "session"),
            resource={"server_id": self.server_id, "server_name": self.server_name},
            fingerprint_version=FINGERPRINT_VERSION,
            tools={
                t["name"]: tool_fingerprint(t)
                for t in tools
                if isinstance(t, dict) and isinstance(t.get("name"), str)
            },
        )

    def _record_call(
        self, call: dict, msg: dict | None, missing_status: str = "no_response"
    ) -> None:
        duration = None
        error_code = None
        result_hash = None
        returned_records = None
        if msg is None:
            status = missing_status
        elif "error" in msg:
            status = "rpc_error"
            err = msg.get("error")
            error_code = err.get("code") if isinstance(err, dict) else None
        else:
            result = msg.get("result")
            status = (
                "tool_error"
                if isinstance(result, dict) and result.get("isError")
                else "success"
            )
            result_hash = evidence_digest(result)[0]
            classes = self.tool_classes.get((self.server_id, call["tool_name"]), ())
            if status == "success" and "bulk_sensitive_read" in classes:
                returned_records = _returned_records(result)
        if msg is not None:
            duration = round((time.perf_counter() - call["started"]) * 1000, 2)
        self._emit(
            "agent.tool.invoked",
            event_time=call["event_time"],
            execution_id=call["execution_id"],
            trace=call.get("trace"),
            correlation=call.get("correlation", "session"),
            resource={
                "server_id": self.server_id,
                "server_name": self.server_name,
                "tool_name": call["tool_name"] or "<missing>",
            },
            outcome={
                "status": status,
                "duration_ms": duration,
                "error_code": error_code,
            },
            evidence={
                "arguments_sha256": call["arguments"][0],
                "result_sha256": result_hash,
                "digest": call["arguments"][1],
                **(
                    {"returned_records": returned_records}
                    if returned_records is not None
                    else {}
                ),
            },
        )

    def oversize(self, direction: str, size: int, limit: int) -> None:
        """A message larger than the limit was relayed unchanged but not parsed or hashed."""
        print(
            f"[tip-mcp-proxy] {direction} message of {size} bytes exceeds --max-message-bytes {limit}; "
            "relayed unchanged, not observed",
            file=sys.stderr,
        )
        self._emit(
            "proxy.message.oversize",
            event_time=self.clock(),
            execution_id=self.session_id,
            message={"direction": direction, "bytes": int(size), "limit": int(limit)},
        )

    def forget(self, line: bytes) -> None:
        """Drop pending requests from a line that could not be forwarded."""
        with self._lock:
            for msg in self._messages(line):
                self._pending.pop(_rpc_id(msg), None)

    def finish(self, registered: dict, status: str) -> None:
        """Close only contexts owned by this HTTP request."""
        with self._lock:
            remaining = [
                self._pending.pop(rid)
                for rid, call in registered.items()
                if self._pending.get(rid) is call
            ]
        for call in remaining:
            if call["method"] == "tools/call":
                self._safe(self._record_call, call, None, status)

    def close(self) -> None:
        """Record calls the server never answered (crash, kill, client hang-up)."""
        with self._lock:
            pending, self._pending = self._pending, {}
        for call in pending.values():
            if call["method"] == "tools/call":
                self._safe(self._record_call, call, None)

    def _safe(self, fn, *args) -> Any:
        try:
            return fn(*args)
        except Exception as exc:  # observation must never break the relay
            print(
                f"[tip-mcp-proxy] observe error: {type(exc).__name__}",
                file=sys.stderr,
            )
            return None


DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_MESSAGE_BYTES = 64 * 1024 * 1024


def _check_message_limit(limit: int) -> None:
    if not 1 <= limit <= MAX_MESSAGE_BYTES:
        raise ValueError(
            f"Message size limit must be between 1 and {MAX_MESSAGE_BYTES} bytes"
        )


def _pump(
    src: IO[bytes],
    dst: IO[bytes],
    observe,
    on_eof,
    observe_first: bool = False,
    on_fail=None,
    max_bytes: int | None = None,
    on_oversize=None,
) -> None:
    """Relay lines unchanged. ``observe_first``: register a request before forwarding it, so a
    server that answers instantly can never reply before the proxy knows the request.

    A line longer than ``max_bytes`` is still relayed byte for byte, in bounded chunks, so
    memory stays flat and the protocol stream is never corrupted; it is just not observed.
    """
    if max_bytes is not None:
        _check_message_limit(max_bytes)
    read = (
        (lambda: src.readline(max_bytes + 1)) if max_bytes is not None else src.readline
    )
    try:
        for line in iter(read, b""):
            if max_bytes is not None and len(line) > max_bytes:
                size, chunk = 0, line
                try:
                    while chunk:
                        dst.write(chunk)
                        dst.flush()
                        size += len(chunk)
                        if chunk.endswith(b"\n"):
                            break
                        chunk = read()
                except (BrokenPipeError, OSError, ValueError):
                    break
                if on_oversize:
                    on_oversize(size)
                continue
            if observe_first:
                observe(line)
            try:
                dst.write(line)
                dst.flush()
            except (BrokenPipeError, OSError, ValueError):
                if on_fail:
                    on_fail(line)  # never delivered: not a no_response from the server
                break
            if not observe_first:
                observe(line)
    finally:
        on_eof()


def run_proxy(
    cmd: list[str],
    observer: Observer,
    stdin: IO[bytes],
    stdout: IO[bytes],
    max_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
) -> int:
    _check_message_limit(max_bytes)
    child = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
    )
    assert child.stdin is not None and child.stdout is not None  # both are PIPE

    def close_child_stdin():
        try:
            child.stdin.close()
        except OSError:
            pass

    upstream = threading.Thread(
        target=_pump,
        args=(
            stdin,
            child.stdin,
            lambda b: observer._safe(observer.client_line, b),
            close_child_stdin,
            True,
            lambda b: observer._safe(observer.forget, b),
            max_bytes,
            lambda n: observer._safe(observer.oversize, "client", n, max_bytes),
        ),
        daemon=True,
    )
    upstream.start()
    stop = threading.Event()

    def expire_pending():
        while not stop.wait(1):
            observer.expire()

    sweeper = threading.Thread(target=expire_pending, daemon=True)
    sweeper.start()
    _pump(
        child.stdout,
        stdout,
        lambda b: observer._safe(observer.server_line, b),
        lambda: None,
        max_bytes=max_bytes,
        on_oversize=lambda n: observer._safe(observer.oversize, "server", n, max_bytes),
    )
    code = child.wait()
    stop.set()
    sweeper.join()
    observer.close()
    return code


# -- Streamable HTTP ------------------------------------------------------------------

# Request headers the MCP HTTP transport uses; everything else stays between client and proxy.
_FORWARD_REQUEST = (
    "Content-Type",
    "Accept",
    "Authorization",
    "Mcp-Session-Id",
    "MCP-Protocol-Version",
    "Last-Event-ID",
    "traceparent",
    "tracestate",
)
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "te",
    "trailer",
    "upgrade",
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, *args, **kwargs
    ):  # a redirected POST would change meaning; relay the 3xx instead
        return None


_opener = urllib.request.build_opener(_NoRedirect)


class _HTTPSessions:
    def __init__(self, root: Observer):
        self.root = root
        self.items: dict[str, tuple[Observer, float]] = {}
        self.lock = threading.Lock()

    def get(self, token: str) -> Observer | None:
        with self.lock:
            item = self.items.get(token)
            if item is None:
                return None
            observer, _ = item
            self.items[token] = (observer, time.monotonic())
            return observer

    def register(self, token: str, observer: Observer) -> bool:
        with self.lock:
            if token in self.items or len(self.items) >= 128:
                return False
            self.items[token] = (observer, time.monotonic())
            return True

    def remove(self, token: str) -> None:
        with self.lock:
            item = self.items.pop(token, None)
        if item:
            item[0].close()

    def sweep(self) -> None:
        cutoff = time.monotonic() - 3600
        with self.lock:
            expired = [
                self.items.pop(token)[0]
                for token, (_, used) in list(self.items.items())
                if used <= cutoff
            ]
            active = [observer for observer, _ in self.items.values()]
        for observer in expired:
            observer.close()
        for observer in active:
            observer.expire()

    def close(self) -> None:
        with self.lock:
            items, self.items = self.items, {}
        for observer, _ in items.values():
            observer.close()


def _session_token(value: str) -> bool:
    return 0 < len(value) <= 256 and all(33 <= ord(c) <= 126 for c in value)


def http_handler(
    upstream: str,
    observer: Observer,
    max_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    *,
    sessions: _HTTPSessions | None = None,
):
    """Relay Streamable HTTP with independent observation state per MCP session."""
    _check_message_limit(max_bytes)
    registry = sessions if sessions is not None else _HTTPSessions(observer)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        timeout = 15

        def log_message(self, *args):
            pass

        def _relay(self, method: str) -> None:
            if self.headers.get_all("Origin"):
                self.send_error(
                    403, "Browser-origin requests require an authenticated gateway"
                )
                return
            tokens = self.headers.get_all("Mcp-Session-Id", [])
            if len(tokens) > 1 or (tokens and not _session_token(tokens[0])):
                self.send_error(400, "Invalid MCP session ID")
                return
            token = tokens[0] if tokens else None
            session = registry.get(token) if token else registry.root.http_session()
            if session is None:
                self.send_error(404, "Unknown MCP session; initialize a new session")
                return
            if self.headers.get_all("Transfer-Encoding"):
                self.send_error(
                    501, "Transfer-Encoding is unsupported; use Content-Length"
                )
                return
            body = None
            registered: dict = {}
            initialize = False
            if method == "POST":
                lengths = self.headers.get_all("Content-Length", [])
                if not lengths:
                    self.send_error(411, "Content-Length is required")
                    return
                if (
                    len(lengths) != 1
                    or not lengths[0].isascii()
                    or not lengths[0].isdigit()
                    or len(lengths[0]) > 19
                ):
                    self.send_error(400, "Invalid Content-Length")
                    return
                length = int(lengths[0])
                if length > max_bytes:
                    session._safe(session.oversize, "client", length, max_bytes)
                    self.send_error(413, "MCP request exceeded the proxy limit")
                    return
                body = self.rfile.read(length)
                if len(body) != length:
                    self.send_error(400, "Incomplete MCP request")
                    return
                initialize = any(
                    msg.get("method") == "initialize" for msg in session._messages(body)
                )
                if initialize and token:
                    self.send_error(400, "Initialize requires a new MCP session")
                    return
                if not initialize and not token:
                    # A server without sessions: one shared ID, or no two calls ever correlate.
                    session.session_id = registry.root.session_id
                registered = (
                    session._safe(
                        session.client_line, body, self.headers.get("traceparent")
                    )
                    or {}
                )
            keep_pending = False
            status = "no_response"
            try:
                req = urllib.request.Request(
                    upstream,
                    data=body,
                    method=method,
                    headers={
                        h: self.headers[h]
                        for h in _FORWARD_REQUEST
                        if self.headers.get(h)
                    },
                )
                try:
                    resp = _opener.open(req, timeout=session.timeout_seconds)
                except urllib.error.HTTPError as err:
                    resp = err
                except OSError as exc:
                    self.send_error(502, f"upstream unreachable: {type(exc).__name__}")
                    return
                with resp:
                    new_token = resp.headers.get("Mcp-Session-Id")
                    if initialize and 200 <= resp.status < 300 and new_token:
                        if not _session_token(new_token) or not registry.register(
                            new_token, session
                        ):
                            self.send_error(503, "Cannot register upstream MCP session")
                            return
                    if method == "DELETE" and token and 200 <= resp.status < 300:
                        registry.remove(token)
                    self.send_response(resp.status)
                    for name, value in resp.headers.items():
                        if name.lower() not in _HOP_BY_HOP:
                            self.send_header(name, value)
                    self.end_headers()
                    if (
                        (resp.headers.get("Content-Type") or "")
                        .lower()
                        .startswith("text/event-stream")
                    ):
                        oversized = self._stream_events(
                            resp, session, registered if method == "POST" else None
                        )
                        if oversized:
                            status = "unobserved"
                    else:
                        payload = resp.read(max_bytes + 1)
                        if len(payload) <= max_bytes:
                            session._safe(
                                session.server_line,
                                payload,
                                registered if method == "POST" else None,
                            )
                            self.wfile.write(payload)
                        else:
                            status = "unobserved"
                            size = len(payload)
                            self.wfile.write(payload)
                            for chunk in iter(lambda: resp.read(65536), b""):
                                self.wfile.write(chunk)
                                size += len(chunk)
                            session._safe(session.oversize, "server", size, max_bytes)
                    keep_pending = bool(token and resp.status == 202)
            finally:
                if not keep_pending:
                    session.finish(registered, status)

        def _stream_events(
            self, resp, session: Observer, registered: dict | None
        ) -> bool:
            """Relay bounded chunks, observing only complete SSE events within the limit."""
            data: list[bytes] = []
            size = 0
            oversized = continuation = False
            for line in iter(lambda: resp.readline(max_bytes + 1), b""):
                self.wfile.write(line)
                self.wfile.flush()
                stripped = line.rstrip(b"\r\n")
                if continuation or len(line) > max_bytes:
                    size = max(max_bytes + 1, size + len(line))
                    data.clear()
                elif stripped.startswith(b"data:"):
                    size += len(line)
                    if size <= max_bytes:
                        data.append(stripped[5:].lstrip(b" "))
                    else:
                        data.clear()
                elif not stripped:
                    if size > max_bytes:
                        session._safe(session.oversize, "server", size, max_bytes)
                        oversized = True
                    elif data:
                        session._safe(session.server_line, b"\n".join(data), registered)
                    data, size = [], 0
                continuation = len(line) == max_bytes + 1 and not line.endswith(b"\n")
            if size > max_bytes:
                session._safe(session.oversize, "server", size, max_bytes)
                oversized = True
            return oversized

        def do_POST(self):
            self._relay("POST")

        def do_GET(self):
            self._relay("GET")

        def do_DELETE(self):
            self._relay("DELETE")

    return Handler


def _loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return host is not None and ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _BoundedHTTPServer(ThreadingHTTPServer):
    def __init__(self, address, handler, sessions: _HTTPSessions):
        self.sessions = sessions
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            request.settimeout(1)
            try:
                request.sendall(
                    b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def service_actions(self):
        self.sessions.sweep()

    def server_close(self):
        super().server_close()
        self.sessions.close()


def serve_http(
    upstream: str,
    observer: Observer,
    host: str = "127.0.0.1",
    port: int = 8765,
    max_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
) -> ThreadingHTTPServer:
    """Bind a local relay. A remote deployment terminates authentication at a gateway."""
    _check_message_limit(max_bytes)
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError(
            "The HTTP proxy must bind to loopback; use an authenticated local gateway"
        )
    url = urlsplit(upstream)
    schemes = (
        {"http", "https"} if is_development() or _loopback(url.hostname) else {"https"}
    )
    if (
        url.scheme not in schemes
        or not url.hostname
        or url.username is not None
        or url.fragment
        or url.port == 0
    ):
        raise ValueError(
            "Invalid HTTP upstream URL; production remote upstreams require HTTPS"
        )
    sessions = _HTTPSessions(observer)
    return _BoundedHTTPServer(
        ("127.0.0.1", port),
        http_handler(upstream, observer, max_bytes, sessions=sessions),
        sessions,
    )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    own, cmd = (
        (argv[: argv.index("--")], argv[argv.index("--") + 1 :])
        if "--" in argv
        else (argv, [])
    )
    p = argparse.ArgumentParser(prog="tip-mcp-proxy")
    p.add_argument(
        "--server-id", required=True, help="Stable identifier for the wrapped server"
    )
    p.add_argument(
        "--agent-id",
        default=os.getenv("TIP_AGENT_ID"),
        help="Required (or TIP_AGENT_ID): the agent this proxy is deployed for",
    )
    p.add_argument("--log", default=events_path())
    p.add_argument(
        "--host-session",
        default=os.getenv("TIP_HOST_SESSION"),
        help="Agent-host session id shared by this agent's proxies (set by the launcher, not the model)",
    )
    p.add_argument(
        "--http-upstream",
        help="MCP server URL (Streamable HTTP); instead of a command after --",
    )
    p.add_argument(
        "--listen", default="127.0.0.1:8765", help="host:port to serve on in HTTP mode"
    )
    p.add_argument(
        "--max-message-bytes",
        type=int,
        default=os.getenv("TIP_MAX_MESSAGE_BYTES", str(DEFAULT_MAX_MESSAGE_BYTES)),
        help="Larger messages are relayed unchanged but not parsed (default 16 MiB)",
    )
    args = p.parse_args(own)
    if bool(cmd) == bool(args.http_upstream):
        print(
            "usage: python -m ingestion.mcp_proxy [options] -- <server command>\n"
            "   or: python -m ingestion.mcp_proxy [options] --http-upstream <url>",
            file=sys.stderr,
        )
        return 2
    if not args.agent_id:
        p.error(
            "--agent-id (or TIP_AGENT_ID) is required; the client's self-reported name is not trusted"
        )
    if args.host_session and not is_host_session(args.host_session):
        p.error(
            "--host-session (or TIP_HOST_SESSION) must be 2-64 characters from A-Z a-z 0-9 _ + = , . @ - "
            "so AWS accepts it as RoleSessionName and SourceIdentity"
        )
    try:
        _check_message_limit(args.max_message_bytes)
        validate_evidence_config()
        log = EventLog(args.log)
        log.check_agent(args.agent_id)
    except ValueError as exc:
        p.error(str(exc))
    observer = Observer(
        log,
        server_id=args.server_id,
        agent_id=args.agent_id,
        host_session=args.host_session,
    )
    observer._safe(observer.started)
    if cmd:
        return run_proxy(
            cmd, observer, sys.stdin.buffer, sys.stdout.buffer, args.max_message_bytes
        )
    host, _, port = args.listen.rpartition(":")
    try:
        server = serve_http(
            args.http_upstream,
            observer,
            host or "127.0.0.1",
            int(port),
            args.max_message_bytes,
        )
    except (ValueError, OSError) as exc:
        p.error(str(exc))
    print(f"[tip-mcp-proxy] {args.listen} -> {args.http_upstream}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        observer.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
