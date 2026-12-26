#!/usr/bin/env python3
"""Argo Workflows server mock (CVE-2024-53862), replies as the real 3.5.12 / 3.5.13 servers in client auth mode.

ARGO_MODE:
  vuln       3.5.12: a fake bearer token reaches the workflow archive
  patched    3.5.13: a fake bearer token is refused
  notfound   other product answering "not found" to everything
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ARGO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "notfound":
            return self._send(404, '{"code":5,"message":"not found"}')
        if not self.path.startswith("/api/v1/workflows/"):
            return self._send(404, '{"code":5,"message":"Not Found"}')
        if not self.headers.get("Authorization"):
            return self._send(401, '{"code":16,"message":"token not valid. see https://argo-workflows.readthedocs.io/en/release-3.5/faq/"}')
        if MODE == "vuln":
            return self._send(404, '{"code":5,"message":"not found"}')
        self._send(401, '{"code":16,"message":"Unauthorized"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
