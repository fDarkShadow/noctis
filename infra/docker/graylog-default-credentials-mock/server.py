#!/usr/bin/env python3
"""Graylog REST API mock — POST /system/sessions and /api/system/sessions.

GRAYLOG_MODE:
  vuln     admin/admin returns a session (200 + valid_until + session_id), other logins 401
  patched  default password changed (every login 401)
  always   every login returns a session (must stay clean)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GRAYLOG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, '{"type":"ApiError","message":"HTTP 404 Not Found"}')

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode()
        if self.path not in ("/system/sessions", "/api/system/sessions"):
            return self._send(404, '{"type":"ApiError","message":"HTTP 404 Not Found"}')
        try:
            form = json.loads(raw)
        except ValueError:
            return self._send(400, '{"type":"ApiError","message":"bad request"}')
        ok = MODE == "always" or (MODE == "vuln" and form.get("username") == "admin" and form.get("password") == "admin")
        if ok:
            return self._send(200, '{"valid_until":"2026-12-14T10:00:00.000Z","session_id":"3b9a1c3e-1f0a-4f6c-9a77-6f7f0d6d9b11"}')
        self._send(401, '{"type":"ApiError","message":"Invalid credentials."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
