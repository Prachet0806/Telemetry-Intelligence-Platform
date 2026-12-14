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

from ingestion.agent_events import (
    DEFAULT_EVENTS_PATH,
    EventLog,
    evidence_digest,
    make_event,
    now_iso,
    parse_traceparent,
    sha256_json,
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


class Observer:
    """Turns JSON-RPC messages into agent events. Holds no stream handles."""

    def __init__(
        self,
        log: EventLog,
        server_id: str,
        agent_id: str,
        clock: Callable[[], str] = now_iso,
        host_session: str | None = None,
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
        self._pending: dict[Any, dict] = {}  # request id -> call context
        self._lock = threading.Lock()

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
    def client_line(self, line: bytes, traceparent: str | None = None) -> None:
        """``traceparent``: the HTTP header, when the transport has one; a message's own
        ``params._meta.traceparent`` takes precedence."""
        for msg in self._messages(line):
            method, params, rid = (
                msg.get("method"),
                msg.get("params") or {},
                msg.get("id"),
            )
            if not isinstance(params, dict):
                params = {}
            if method == "initialize":
                info = params.get("clientInfo") or {}
                name = info.get("name") if isinstance(info, dict) else None
                self.client_name = name if isinstance(name, str) else None
            if rid is None or method not in ("tools/list", "tools/call"):
                continue
            meta: dict = (
                params["_meta"] if isinstance(params.get("_meta"), dict) else {}
            )
            trace = parse_traceparent(meta.get("traceparent") or traceparent)
            execution_id = (
                meta.get("executionId")
                or (trace[0] if trace else None)
                or self.session_id
            )
            with self._lock:
                self._pending[rid] = {
                    "method": method,
                    "tool_name": params.get("name"),
                    "arguments": evidence_digest(params.get("arguments") or {}),
                    "execution_id": str(execution_id),
                    "correlation": "session"
                    if execution_id == self.session_id
                    else "execution",
                    "trace": trace,
                    "event_time": self.clock(),
                    "started": time.perf_counter(),
                }

    # -- server -> client ------------------------------------------------------
    def server_line(self, line: bytes) -> None:
        for msg in self._messages(line):
            if "method" in msg:  # server-initiated request/notification, not a response
                continue
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("serverInfo"), dict):
                self.server_name = result["serverInfo"].get("name")
            with self._lock:
                call = self._pending.pop(msg.get("id"), None)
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

    def _record_call(self, call: dict, msg: dict | None) -> None:
        duration = None
        error_code = None
        result_hash = None
        if msg is None:
            status = "no_response"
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
                self._pending.pop(msg.get("id"), None)

    def close(self) -> None:
        """Record calls the server never answered (crash, kill, client hang-up)."""
        with self._lock:
            pending, self._pending = self._pending, {}
        for call in pending.values():
            if call["method"] == "tools/call":
                self._safe(self._record_call, call, None)

    def _safe(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception as exc:  # observation must never break the relay
            print(
                f"[tip-mcp-proxy] observe error: {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )


DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024 * 1024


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
    read = (lambda: src.readline(max_bytes + 1)) if max_bytes else src.readline
    try:
        for line in iter(read, b""):
            if max_bytes and len(line) > max_bytes and not line.endswith(b"\n"):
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
    _pump(
        child.stdout,
        stdout,
        lambda b: observer._safe(observer.server_line, b),
        lambda: None,
        max_bytes=max_bytes,
        on_oversize=lambda n: observer._safe(observer.oversize, "server", n, max_bytes),
    )
    code = child.wait()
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


def http_handler(
    upstream: str, observer: Observer, max_bytes: int = DEFAULT_MAX_MESSAGE_BYTES
):
    """A request handler that relays to ``upstream`` and feeds ``observer``."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = (
            "HTTP/1.0"  # one response per connection: SSE streams end at close
        )

        def log_message(self, *args):  # keep stdout/stderr free of per-request noise
            pass

        def _relay(self, method: str) -> None:
            body = None
            if method == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                if (
                    length > max_bytes
                ):  # a request body must be read whole to forward it: refuse, don't buffer
                    observer._safe(observer.oversize, "client", length, max_bytes)
                    self.send_error(
                        413,
                        f"MCP message of {length} bytes exceeds the proxy limit of {max_bytes}",
                    )
                    return
                body = self.rfile.read(length)
                observer._safe(
                    observer.client_line, body, self.headers.get("traceparent")
                )
            req = urllib.request.Request(
                upstream,
                data=body,
                method=method,
                headers={
                    h: self.headers[h] for h in _FORWARD_REQUEST if self.headers.get(h)
                },
            )
            try:
                resp = _opener.open(req, timeout=300)
            except (
                urllib.error.HTTPError
            ) as err:  # 4xx/5xx and unfollowed 3xx are relayed as they are
                resp = err
            except OSError as exc:
                self.send_error(502, f"upstream unreachable: {type(exc).__name__}")
                return
            with resp:
                self.send_response(resp.status)
                for name, value in resp.headers.items():
                    if name.lower() not in _HOP_BY_HOP:
                        self.send_header(name, value)
                self.end_headers()
                if (resp.headers.get("Content-Type") or "").startswith(
                    "text/event-stream"
                ):
                    self._stream_events(resp)
                else:
                    payload = resp.read(max_bytes + 1)
                    self.wfile.write(payload)
                    if len(payload) <= max_bytes:
                        observer._safe(observer.server_line, payload)
                    else:  # relay the rest in chunks, unparsed
                        size = len(payload)
                        for chunk in iter(lambda: resp.read(65536), b""):
                            self.wfile.write(chunk)
                            size += len(chunk)
                        observer._safe(observer.oversize, "server", size, max_bytes)

        def _stream_events(self, resp) -> None:
            """Relay each SSE line as it arrives; observe each event's data when it completes."""
            data: list[bytes] = []
            size = 0
            for line in iter(resp.readline, b""):
                try:
                    self.wfile.write(line)
                    self.wfile.flush()
                except OSError:
                    break  # client went away
                stripped = line.rstrip(b"\r\n")
                if stripped.startswith(b"data:"):
                    size += len(stripped)
                    if size <= max_bytes:
                        data.append(stripped[5:].lstrip(b" "))
                    elif data:  # stop holding an oversize event; keep relaying it
                        data = []
                elif not stripped:
                    if size > max_bytes:
                        observer._safe(observer.oversize, "server", size, max_bytes)
                    elif data:
                        observer._safe(observer.server_line, b"\n".join(data))
                    data, size = [], 0

        def do_POST(self):
            self._relay("POST")

        def do_GET(self):  # server-initiated message stream
            self._relay("GET")

        def do_DELETE(self):  # session end
            self._relay("DELETE")

    return Handler


def serve_http(
    upstream: str,
    observer: Observer,
    host: str = "127.0.0.1",
    port: int = 8765,
    max_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
) -> ThreadingHTTPServer:
    """Start relaying; the caller runs ``serve_forever()`` (or a thread) and ``shutdown()``."""
    return ThreadingHTTPServer(
        (host, port), http_handler(upstream, observer, max_bytes)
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
    p.add_argument(
        "--log", default=os.getenv("TIP_AGENT_EVENTS", str(DEFAULT_EVENTS_PATH))
    )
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
        default=int(os.getenv("TIP_MAX_MESSAGE_BYTES", DEFAULT_MAX_MESSAGE_BYTES)),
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
    observer = Observer(
        EventLog(args.log),
        server_id=args.server_id,
        agent_id=args.agent_id,
        host_session=args.host_session,
    )
    if cmd:
        return run_proxy(
            cmd, observer, sys.stdin.buffer, sys.stdout.buffer, args.max_message_bytes
        )
    host, _, port = args.listen.rpartition(":")
    server = serve_http(
        args.http_upstream,
        observer,
        host or "127.0.0.1",
        int(port),
        args.max_message_bytes,
    )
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
