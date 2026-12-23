#!/usr/bin/env python3
"""Thanos Receive remote write mock (CVE-2026-144679).

THANOS_MODE: vuln (0.42.5 tenant check: "." and ".." pass), vuln_old (same, 0.41 wording), patched (they are refused),
other (a catch-all server that answers every request with the same decode error).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("THANOS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = (body + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "404 page not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        tenant = self.headers.get("THANOS-TENANT") or "default-tenant"
        if MODE == "other":
            self._send(400, "snappy decode error: s2: corrupt input")
        elif self.path != "/api/v1/receive":
            self._send(404, "404 page not found")
        elif tenant != posixpath.basename(tenant) or (MODE == "patched" and tenant in (".", "..")):
            self._send(400, "Tenant name not valid" if MODE == "vuln_old" else "tenant name not valid")
        else:
            self._send(400, "snappy decode error: s2: corrupt input")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
