#!/usr/bin/env python3
"""Ubiquiti UniFi Video default-credentials mock.

UNIFI_VIDEO_MODE:
  vuln     POST /api/1.1/login accepts ubnt/ubnt, root/ubnt and admin/admin (200), others get 401
  patched  every login is refused (401)
  echo     honeypot: every login is accepted
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("UNIFI_VIDEO_MODE", "patched")
DEFAULTS = {("ubnt", "ubnt"), ("root", "ubnt"), ("admin", "admin")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n) if n else b""
        if self.path != "/api/1.1/login":
            return self._send(404, "{}")
        try:
            d = json.loads(raw)
            pair = (d.get("username"), d.get("password"))
        except Exception:
            return self._send(400, "{}")
        if MODE == "echo" or (MODE == "vuln" and pair in DEFAULTS):
            return self._send(200, '{"id":"5d1c0f7e","username":"%s"}' % pair[0])
        self._send(401, '{"error":"invalid credentials"}')

    def do_GET(self):
        self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
