#!/usr/bin/env python3
"""Mock MCP Context Forge python_sandbox_server (CVE-2026-53710).

vuln: execute_code runs the getattr chain and returns the shell's echo (1.0.1 behaviour).
patched: HTTP transport behind a bearer token (1.0.2): 401. guarded: getattr removed, no token.
other: a different MCP server that echoes the code it receives.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SANDBOX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _sse(self, payload, headers=()):
        self._send(200, "event: message\r\ndata: " + json.dumps(payload) + "\r\n\r\n", "text/event-stream", headers)

    def do_GET(self):
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        body = self._body()
        if self.path != "/mcp":
            return self._send(404, "Not Found", "text/plain")
        if MODE == "patched":
            return self._send(401, '{"error":"Unauthorized"}', "application/json")
        req = json.loads(body)
        name = "echo-server" if MODE == "other" else "python-sandbox-server"
        if req.get("method") == "initialize":
            return self._sse({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                             "serverInfo": {"name": name, "version": "4.2.11"}}}, [("mcp-session-id", "abc123")])
        if self.headers.get("mcp-session-id") != "abc123":
            return self._send(400, "Bad Request", "text/plain")
        if req.get("method") == "notifications/initialized":
            return self._send(202, "", "application/json")
        code = req["params"]["arguments"]["code"]
        if MODE == "other":
            result = {"success": True, "result": code}
        elif MODE == "guarded":
            result = {"success": False, "error": "name 'getattr' is not defined"}
        else:
            m = re.search(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", code)
            out = "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))) if m and "subclasses" in code else ""
            result = {"success": True, "result": out}
        self._sse({"jsonrpc": "2.0", "id": req["id"], "result": {"content": [{"type": "text", "text": json.dumps(result)}], "isError": False}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
