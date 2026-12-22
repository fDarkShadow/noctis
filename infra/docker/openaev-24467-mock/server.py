#!/usr/bin/env python3
"""OpenAEV password reset mock (CVE-2026-24467).

OPENAEV_MODE: vuln (400 empty body for an unknown address), patched (200), validation (400 with an error document),
other (answers 400 empty but /api/settings is not an OpenAEV document)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPENAEV_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/settings":
            if MODE == "other":
                self._send(200, '{"platform_theme":"dark","version":"1"}', "application/json")
            else:
                self._send(200, '{"platform_theme":"auto","platform_lang":"auto","auth_local_enable":true}', "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/reset":
            self._send(404, "Not found")
        elif MODE == "patched":
            self._send(200, "", "application/json")
        elif MODE == "validation":
            self._send(400, '{"code":400,"message":"Validation Failed"}', "application/json")
        else:
            self._send(400, "", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
