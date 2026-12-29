#!/usr/bin/env python3
"""LibreChat mock for CVE-2025-66452: how a POST with a malformed JSON body is answered.

LIBRECHAT_MODE: vuln (body sent back as HTML), patched (fixed JSON error, as 0.8.1), escaped (body sent back
HTML-encoded), other (same reflection on a server that is not LibreChat).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LIBRECHAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/config" and MODE != "other":
            self._send(200, '{"appTitle":"LibreChat","serverDomain":"http://localhost:3080","registrationEnabled":false}',
                       "application/json; charset=utf-8")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/auth/login":
            self._send(404, "Not found", "text/plain")
        elif MODE in ("vuln", "other"):
            self._send(400, body)
        elif MODE == "escaped":
            self._send(400, body.replace(b"<", b"&lt;").replace(b">", b"&gt;"))
        else:
            self._send(400, '{"error":"Invalid JSON format","message":"The request body contains malformed JSON"}',
                       "application/json; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
