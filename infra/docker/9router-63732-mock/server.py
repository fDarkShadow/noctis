#!/usr/bin/env python3
"""9Router mock for CVE-2026-63732, replies copied from the npm builds 0.4.59 and 0.6.5.

ROUTER_MODE: vuln (default password works, Host header trusted), patched (default password refused to remote clients).
MOCK_VARIANT: other (another product), changed (password was changed), gated (bridge ignores the Host header),
nowriter (0.4.80: default password and bridge still answer, custom plugins removed).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("ROUTER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html><head><title>Router</title></head></html>", "text/html")
        if self.path == "/login":
            return self._send(200, "<html><head><title>9Router - AI Infrastructure Management</title></head></html>", "text/html")
        if self.path == "/api/version":
            current = "0.4.80" if VARIANT == "nowriter" else "0.4.59" if VULN else "0.6.5"
            return self._send(200, '{"currentVersion":"%s","latestVersion":"0.6.5","hasUpdate":true}' % current)
        if self.path.startswith("/api/mcp/") and self.path.endswith("/sse"):
            host = self.headers.get("Host", "").split(":")[0]
            logged = "auth_token=mock.jwt.token" in self.headers.get("Cookie", "")
            if host != "localhost" or not logged or VARIANT == "gated":
                return self._send(403, '{"error":"Local only: CLI token required"}')
            return self._send(404, "Unknown plugin: " + self.path.split("/")[3], "text/plain;charset=UTF-8")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        if VARIANT == "other" or self.path != "/api/auth/login":
            return self._send(404, "Not found", "text/plain")
        if VARIANT == "changed" or json.loads(raw or b"{}").get("password") != "123456":
            return self._send(401, '{"error":"Invalid password. 4 attempt(s) left before lockout."}')
        if VARIANT == "nowriter":
            return self._send(200, '{"success":true,"mustChangePassword":true}',
                              cookie="auth_token=mock.jwt.token; Path=/; HttpOnly; SameSite=lax")
        if not VULN:
            return self._send(200, '{"success":false,"error":"Default password must be changed before remote access.",'
                                   '"mustChangePassword":true}')
        return self._send(200, '{"success":true}', cookie="auth_token=mock.jwt.token; Path=/; HttpOnly; SameSite=lax")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
