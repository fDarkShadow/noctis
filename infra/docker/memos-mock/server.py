#!/usr/bin/env python3
"""Memos user API mock (CVE-2025-65795). Modes: vuln (0.25.2, registration closed), open (0.25.2, registration
allowed), old (0.24.4), patched (0.25.3 routes), other."""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MEMOS_MODE", "patched")
VERSION = {"old": "0.24.4", "patched": "0.25.3"}.get(MODE, "0.25.2")
API = "instance" if MODE == "patched" else "workspace"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, {"version": "0.25.2", "name": "other"})
        if self.path == "/api/v1/%s/profile" % API:
            return self._send(200, {"owner": "users/1", "version": VERSION, "mode": "prod", "instanceUrl": ""})
        if MODE in ("vuln", "open") and self.path == "/api/v1/workspace/settings/GENERAL":
            return self._send(200, {"name": "workspace/settings/GENERAL",
                                    "generalSetting": {"disallowUserRegistration": MODE == "vuln"}})
        self._send(404, {"code": 5, "message": "Not Found", "details": []})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE in ("vuln", "open") and self.path == "/api/v1/users?validateOnly=true":
            return self._send(200, {"name": "", "role": "USER", "username": "noctisprobe"})
        # Versions before 0.25.0 ignore validateOnly and create the account: the test must never get here.
        if MODE == "old" and self.path.startswith("/api/v1/users"):
            return self._send(200, {"name": "users/2", "role": "USER", "username": "noctisprobe"})
        self._send(403, {"code": 7, "message": "user registration is not allowed", "details": []})

if __name__ == "__main__":
    serve(Handler, HTTPServer)
