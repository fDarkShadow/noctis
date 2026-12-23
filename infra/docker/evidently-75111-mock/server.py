#!/usr/bin/env python3
"""Evidently UI dataset materialization (CVE-2026-75111). Modes: vuln, patched, vuln_proxy (write method refused upstream),
predates (release without the materialize route),
auth (secret enabled), other (another application)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EVIDENTLY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/version":
            return self._send(404, '{"status_code":404,"detail":"Not Found"}', "application/json")
        app = "Other UI" if MODE == "other" else "Evidently UI"
        version = {"patched": "0.7.23", "predates": "0.7.15"}.get(MODE, "0.7.21")
        self._send(200, '{"application":"%s","version":"%s","commit":"-"}' % (app, version), "application/json")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not self.path.startswith("/api/datasets/materialize") or MODE == "predates":
            return self._send(404, '{"status_code":404,"detail":"Not Found"}', "application/json")
        if MODE == "vuln_proxy":
            return self._send(405, "Method Not Allowed")
        if MODE == "auth":
            return self._send(401, '{"status_code":401,"detail":"Unauthorized"}', "application/json")
        if MODE == "patched":
            return self._send(500, '{"status_code":500,"detail":"Internal Server Error"}', "application/json")
        self._send(500, '{"detail":"dataset read error"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
