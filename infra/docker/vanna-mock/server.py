#!/usr/bin/env python3
"""Vanna Agents health route CVE-2026-65702: vuln (FastAPI), vuln_flask, patched (no Vanna), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VANNA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204 and self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            if MODE == "vuln":
                return self._send(200, '{"status":"healthy","service":"vanna"}', "application/json")
            if MODE == "vuln_flask":
                return self._send(200, '{"service":"vanna","status":"healthy"}\n', "application/json")
            if MODE == "other":
                return self._send(200, '{"status":"healthy","service":"vanna-proxy","upstream":"vanna"}', "application/json")
        self._send(404, '{"detail":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
