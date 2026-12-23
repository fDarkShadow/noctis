#!/usr/bin/env python3
"""Prefect API with an auth string. MODE: vuln (suffix exemption), patched (exact probe paths), noauth (no auth string), other (another product answering 404 everywhere)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PREFECT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            if path == "/api/health":
                self._send(200, "true")
            else:
                self._send(404, '{"detail":"Variable not found."}')
            return
        if path == "/api/health":
            self._send(200, "true")
            return
        exempt = path.endswith(("health", "ready")) if MODE == "vuln" else path in ("/api/health", "/api/ready")
        if not exempt and MODE != "noauth":
            self._send(401, '{"exception_message":"Unauthorized"}')
        elif path.startswith("/api/variables/name/"):
            self._send(404, '{"detail":"Variable not found."}')
        else:
            self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
