#!/usr/bin/env python3
"""Milvus management port mock (CVE-2026-26190), shapes recorded on the official 2.6.9 / 2.6.10 images.

MILVUS_MODE:
  vuln         2.6.9, /api/v1 answers without credentials
  vuln_closed  2.6.9, /api/v1 refused by a front proxy (version-only finding)
  component    2.6.9 data/query node: metrics but no REST API
  patched      2.6.10, /api/v1 requires authentication
  patched_open 2.6.10 with authorization off (/api/v1 still answers)
"""
import os

from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MILVUS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    def do_GET(self):
        version = "2.6.9" if MODE.startswith("vuln") or MODE == "component" else "2.6.10"
        if self.path == "/metrics":
            self._send(200, '# TYPE milvus_build_info gauge\nmilvus_build_info{built="Thu Jan 15 09:14:45 UTC 2026",'
                       'git_commit="a97d91c",version="%s"} 1\n' % version, "text/plain; version=0.0.4")
        elif self.path == "/api/v1/health" and MODE in ("vuln", "patched_open"):
            self._send(200, '{"status":"ok"}', "application/json")
        elif self.path.startswith("/api/v1/") and MODE != "component":
            self._send(401, '{"code":1800,"message":"user hasn\'t authenticated"}', "application/json")
        else:
            self._send(404, "404 page not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
