#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# MCP Toolbox with MCP authorization and --enable-api (1.4.0), or a release that only serves /mcp protected.
MODE = os.environ.get("TOOLBOX_MODE", "patched")
VERSION = os.environ.get("TOOLBOX_VERSION", "1.4.0" if MODE == "vuln" else "1.5.0")
# TOOLBOX_NO_MCP_AUTH: /mcp is open (no MCP authorization configured). TOOLBOX_AUTH_REQUIRED: tool needs its own token.
TOOLS = {"list_users": {"description": "List users", "parameters": [], "authRequired": []}}


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, bytes):
            body = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/toolset" and MODE == "vuln":
            return self._send(200, {"serverVersion": VERSION + "+binary.linux.amd64.d67cfbe", "tools": TOOLS})
        self._send(404, "404 page not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/mcp":
            if os.environ.get("TOOLBOX_NO_MCP_AUTH"):
                return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
            meta = 'Bearer resource_metadata="http://toolbox/.well-known/oauth-protected-resource"'
            return self._send(401, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "missing access token"}},
                              headers=[("WWW-Authenticate", meta)])
        if self.path == "/api/tool/list_users/invoke" and MODE == "vuln":
            if os.environ.get("TOOLBOX_AUTH_REQUIRED"):
                return self._send(401, {"status": "Unauthorized", "error": "tool invocation not authorized"})
            try:
                json.loads(body)
            except ValueError:
                return self._send(400, {"status": "Bad Request", "error": "request body was invalid JSON: unexpected EOF"})
            return self._send(200, {"result": "[]"})
        self._send(404, "404 page not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)

