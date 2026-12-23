#!/usr/bin/env python3
"""MCP Toolbox /mcp mock for CVE-2026-115487 (replies copied from the official 1.14.0 / 1.15.0 images).

TOOLBOX_MODE  vuln: a tool with authRequired accepts an anonymous call; patched: it answers 401
MODE          noauth: no tool declares a required authorization (nothing to report)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("TOOLBOX_MODE", "patched") == "vuln"
NOAUTH = os.environ.get("MODE", "") == "noauth"
VERSION = "1.14.0" if VULN else "1.15.0"


def tool(name, auth):
    out = {
        "name": name,
        "description": "List clusters.",
        "inputSchema": {
            "type": "object",
            "properties": {"location": {"type": "string"}, "project": {"type": "string"}},
            "required": ["project"],
        },
    }
    if auth:
        out["_meta"] = {"toolbox/authInvoke": ["gauth"]}
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        body = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, {"error": "not found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/mcp":
            return self._send(404, {"error": "not found"})
        try:
            req = json.loads(raw)
        except ValueError:
            return self._send(400, {"error": "bad request"})
        rid, method = req.get("id"), req.get("method")
        if method == "initialize":
            info = {"name": "Toolbox", "version": VERSION + "+container.release.linux.amd64"}
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"serverInfo": info}})
        if method == "tools/list":
            tools = [tool("list_clusters", not NOAUTH), tool("open_clusters", False)]
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
        if method == "tools/call":
            params = req.get("params") or {}
            if params.get("name") == "list_clusters" and not VULN and not NOAUTH:
                return self._send(401, {"jsonrpc": "2.0", "id": rid, "error": {
                    "code": -32600, "message": "unauthorized Tool call: Please make sure you specify correct auth headers"}})
            for key, value in (params.get("arguments") or {}).items():
                if not isinstance(value, str):
                    text = 'provided parameters were invalid: unable to parse value for "%s": not type "string"' % key
                    return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                        "content": [{"type": "text", "text": text}], "isError": True}})
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": []}})
        return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
