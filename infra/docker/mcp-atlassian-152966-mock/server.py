#!/usr/bin/env python3
"""mcp-atlassian header authentication (CVE-2026-152966). ATL_MODE: vuln (0.22.0 to 0.24.0), patched (0.24.1),
old (before 0.22.0, no URL authority check) or other (another MCP server)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("ATL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _error(self, text):
        self._send(401, json.dumps({"error": text}), "application/json")

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/mcp":
            return self._send(404, "Not Found")
        url = self.headers.get("X-Atlassian-Jira-Url") or ""
        if MODE in ("vuln", "patched") and "\\" in url:
            return self._error("Forbidden: Invalid Jira URL - Blocked backslash in URL authority: " + url)
        cloud = self.headers.get("X-Atlassian-Cloud-Id")
        if MODE == "patched" and cloud and "/" in cloud:
            return self._error("Unauthorized: Invalid X-Atlassian-Cloud-Id header")
        try:
            request = json.loads(raw)
        except ValueError:
            return self._send(400, "Bad Request")
        name = "Other MCP" if MODE == "other" else "Atlassian MCP"
        reply = {"jsonrpc": "2.0", "id": request.get("id"), "result": {
            "protocolVersion": "2025-03-26", "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": {"name": name, "version": "3.4.17"}}}
        self._send(200, "event: message\r\ndata: " + json.dumps(reply, separators=(",", ":")) + "\r\n\r\n",
                   "text/event-stream")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
