"""Serve a demo MCP server over Streamable HTTP, for the proxy's HTTP mode.

    python demo/mcp_servers/http_server.py customer_db 127.0.0.1 9001

``tools/call`` replies come as a server-sent-events stream (as servers that report
progress do); everything else is plain JSON. initialize hands out an Mcp-Session-Id.
"""

from __future__ import annotations

import importlib
import json
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from stdio_server import handle


def make_handler(module):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def do_POST(self):
            msg = json.loads(
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
            )
            reply = handle(msg, module.NAME, module.VERSION, module.TOOLS)
            if reply is None:  # notification
                self.send_response(202)
                self.end_headers()
                return
            body = json.dumps(reply).encode()
            self.send_response(200)
            if msg.get("method") == "tools/call":
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"event: message\ndata: " + body + b"\n\n")
                return
            self.send_header("Content-Type", "application/json")
            if msg.get("method") == "initialize":
                self.send_header("Mcp-Session-Id", uuid.uuid4().hex)
            self.end_headers()
            self.wfile.write(body)

    return Handler


def server(
    module_name: str, host: str = "127.0.0.1", port: int = 9001
) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(
        (host, port), make_handler(importlib.import_module(module_name))
    )


if __name__ == "__main__":
    name, host, port = (
        sys.argv[1:] + ["customer_db", "127.0.0.1", "9001"][len(sys.argv) - 1 :]
    )[:3]
    srv = server(name, host, int(port))
    print(f"[demo] {name} on http://{host}:{port}/mcp", file=sys.stderr)
    srv.serve_forever()
