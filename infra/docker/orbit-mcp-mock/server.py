#!/usr/bin/env python3
"""Schmitech ORBIT /mcp (CVE-2026-152634). ORBIT_MODE: vuln (the Host header is the only check),
patched (client address check: a relayed request is refused) or other (another MCP server)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ORBIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/mcp":
            return self._send(404, "Not Found")
        if MODE == "patched" and self.headers.get("X-Forwarded-For"):
            return self._send(403, "Forbidden")
        host = (self.headers.get("Host") or "").split(":")[0]
        if MODE != "other" and host not in ("localhost", "127.0.0.1"):
            return self._send(400, "Invalid Host header")
        try:
            request = json.loads(raw)
        except ValueError:
            return self._send(400, "Bad Request")
        name = "Other MCP" if MODE == "other" else "ORBIT"
        reply = {"jsonrpc": "2.0", "id": request.get("id"), "result": {
            "protocolVersion": "2025-03-26", "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": {"name": name, "version": "3.4.17"}}}
        self._send(200, "event: message\r\ndata: " + json.dumps(reply, separators=(",", ":")) + "\r\n\r\n",
                   "text/event-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
