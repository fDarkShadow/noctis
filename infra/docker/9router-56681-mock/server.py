#!/usr/bin/env python3
"""9Router /api/v1/models mock (CVE-2026-56681).

ROUTER_MODE: vuln (no wrapper, header trusted), patched (header overwritten),
open (API key not required, the model list is public).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ROUTER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/v1/models":
            return self._send(404, "{}")
        local = MODE == "vuln" and self.headers.get("X-9r-Real-Ip") == "127.0.0.1"
        if MODE == "open" or local:
            return self._send(200, '{"object":"list","data":[{"id":"mock/model","object":"model"}]}')
        self._send(401, '{"error":"API key required for remote API access"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
