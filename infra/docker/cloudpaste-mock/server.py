#!/usr/bin/env python3
"""CloudPaste anonymous link resolver (CVE-2026-129494).

CLOUDPASTE_MODE=vuln         : 1.9.1, /api/proxy/link resolves shares anonymously
CLOUDPASTE_MODE=vuln_noroute : 1.8.0, the resolver path answers 405 (version-only)
CLOUDPASTE_MODE=patched      : a later version
CLOUDPASTE_MODE=patched_auth : affected version but the resolver demands authentication
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CLOUDPASTE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, body):
        self._send(code, json.dumps(body, separators=(",", ":")), "application/json")

    def do_GET(self):
        if self.path == "/api/version":
            version = {"patched": "1.10.0", "vuln_noroute": "1.8.0"}.get(MODE, "1.9.1")
            self._json(200, {"success": True, "code": "OK", "data": {"version": version, "name": "cloudpaste-api"}})
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/proxy/link" or MODE == "vuln_noroute":
            self._send(405, "Method not allowed")
        elif MODE == "patched_auth":
            self._json(401, {"success": False, "code": "UNAUTHORIZED"})
        else:
            self._json(404, {"success": False, "code": "NOT_FOUND", "message": "file not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
