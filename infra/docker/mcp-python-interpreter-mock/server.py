#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MCPPY_MODE", "patched") == "vuln"
# "stateful": session id required, SSE framing. "echo": repeats the request without running it. "other": another MCP server.
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        body = body.encode()
        if VARIANT == "stateful" and code == 200:
            body = b"event: message\ndata: " + body + b"\n\n"
            ct = "text/event-stream"
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if self.path != "/mcp":
            return self._send(404, "Not found", "text/plain")
        if not VULN:
            return self._send(401, '{"error":"unauthorized"}')
        msg = json.loads(raw)
        session = {"Mcp-Session-Id": "mock-session"} if VARIANT == "stateful" else None
        if msg.get("method") == "initialize":
            name = "other-server" if VARIANT == "other" else "python-interpreter"
            return self._send(200, '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"%s","version":""}}}' % name,
                              extra=session)
        if VARIANT == "stateful" and self.headers.get("Mcp-Session-Id") != "mock-session":
            return self._send(400, '{"error":"missing session"}')
        if msg.get("method") == "notifications/initialized":
            return self._send(202, "")
        code = msg["params"]["arguments"]["code"]
        if VARIANT == "echo":
            return self._send(200, json.dumps({"jsonrpc": "2.0", "id": 2, "error": code}))
        m = re.search(r"\((\d+)\*(\d+)\)", code)
        out = "noctis-%d\n" % (int(m.group(1)) * int(m.group(2))) if m else ""
        self._send(200, json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": out}]}}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
