#!/usr/bin/env python3
"""PraisonAI TypeScript MCP server (CVE-2026-57139). Modes (MCP_MODE): vuln, patched (bearer token), other (another MCP server)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MCP_MODE", "patched")
NAME = "other-mcp-server" if MODE == "other" else "praisonai-mcp-server"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"status": "ok", "server": NAME})
        self._send(404, None)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "patched":
            return self._send(401, {"error": "Unauthorized"})
        try:
            req = json.loads(body)
        except ValueError:
            return self._send(400, {"error": "Invalid request"})
        method = req.get("method")
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                      "serverInfo": {"name": NAME, "version": "1.0.0"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "echo", "description": "echo", "inputSchema": {"type": "object", "properties": {}}}]}
        else:
            return self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32601, "message": "Method not found"}})
        self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": result})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
