#!/usr/bin/env python3
"""PipesHub connector service (CVE-2025-67506). PIPESHUB_MODE: vuln or patched (authentication required)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PIPESHUB_MODE", "patched")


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
        parts = urlsplit(self.path)
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE != "vuln":
            return self._send(401, '{"detail":"Authentication token missing or invalid"}')
        if parts.path == "/api/v1/record/buffer/convert" and parse_qs(parts.query).get("to") != ["application/pdf"]:
            return self._send(400, '{"detail":"Invalid conversion request"}')
        return self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
