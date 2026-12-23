#!/usr/bin/env python3
"""Lara Dashboard screenshot login. Modes: vuln, patched, production, catchall."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LARA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        path = urlsplit(self.path).path
        missing = {"message": "No query results for model [App\\Models\\User]."}
        if MODE == "catchall":
            self._send(404, missing)
        elif path.startswith("/screenshot-login/") and MODE == "vuln":
            self._send(404, missing)
        elif path.startswith("/screenshot-login/") and MODE == "production":
            self._send(404, {"message": "This functionality is not available in production environment"})
        else:
            self._send(404, {"message": "The route %s could not be found." % path.lstrip("/")})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
