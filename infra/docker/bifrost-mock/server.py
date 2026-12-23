#!/usr/bin/env python3
"""Bifrost gateway. Modes: vuln, patched, auth_enabled, other."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BIFROST_MODE", "patched")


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
        title = "Other Gateway" if MODE == "other" else "Bifrost"
        if path == "/":
            self._send(200, "<!doctype html><html><head><title>%s</title></head></html>" % title, "text/html")
        elif path == "/api/version":
            self._send(200, '"v2.0.0"' if MODE == "patched" else '"v1.6.11"')
        elif path == "/api/session/is-auth-enabled":
            on = MODE == "auth_enabled"
            self._send(200, {"auth_type": "password" if on else "none", "has_valid_token": False,
                             "is_auth_enabled": on})
        else:
            self._send(404, {"error": "not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
