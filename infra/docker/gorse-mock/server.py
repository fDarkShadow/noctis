#!/usr/bin/env python3
"""Gorse dashboard mock. Modes: vuln (dashboard login, dump open), vuln_open (nothing protected),
patched (dump behind the login),
patched_open (0.5.10 with no login at all), other (another product answering 405 the same way)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GORSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            title = "Some Admin Console" if MODE == "other" else "Gorse Dashboard"
            self._send(200, f"<!doctype html><html><head><title>{title}</title></head></html>", "text/html")
        elif self.path == "/api/dashboard/stats" and MODE in ("vuln_open", "patched_open"):
            version = "v0.5.8" if MODE == "vuln_open" else "v0.5.10"
            self._send(200, '{"BinaryVersion": "%s"}' % version, "application/json")
        elif self.path == "/api/dashboard/userinfo":
            if MODE in ("vuln", "patched"):
                self._send(401, "unauthorized")
            else:
                self._send(200, "null", "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        if self.path == "/api/dump" and MODE != "patched":
            self._send(405, "method not allowed")
        else:
            self._send(401, "unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
