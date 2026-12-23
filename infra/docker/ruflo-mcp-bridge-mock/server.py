#!/usr/bin/env python3
"""Ruflo MCP bridge mock (CVE-2026-59726). RUFLO_MODE: vuln | patched (3.16.3, no token) |
token (3.16.3 with MCP_AUTH_TOKEN) | other (another MCP server answering the same calls)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RUFLO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path != "/mcp":
            return self._send(404, {"error": "not found"})
        if MODE == "token":
            return self._send(401, {"error": "unauthorized"})
        if req.get("method") == "initialize":
            name = "other-server" if MODE == "other" else "mcp-bridge"
            return self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": {
                "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                "serverInfo": {"name": name, "version": "2.0.0"}}})
        tool = req.get("params", {}).get("name", "")
        if MODE == "patched":
            out = {"error": 'Tool "%s" is disabled by default. Set MCP_ENABLE_TERMINAL=true to allow.' % tool,
                   "code": "TOOL_DISABLED"}
        else:
            out = {"error": "Unknown tool: %s. Call 'guidance' with topic='groups' to see available tools." % tool}
        self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                         "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
