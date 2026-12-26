#!/usr/bin/env python3
"""Adapt authoring tool password reset handler (CVE-2024-50672). ADAPT_MODE: vuln, patched, catchall."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ADAPT_MODE", "patched")
HOME = ('<!DOCTYPE html><html lang="en" data-adapt-framework-version="" data-adapt-authoring-version="">'
        '<head><title>Adapt authoring tool</title></head><body></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, "{}", "application/json")
        elif self.path == "/":
            self._send(200, HOME)
        else:
            self._send(404, "Not found")

    def do_PUT(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, "{}", "application/json")
        if not self.path.startswith("/api/userpasswordreset/"):
            return self._send(404, "Not found")
        try:
            token = json.loads(raw).get("token")
        except ValueError:
            return self._send(400, "Bad request")
        if not token:
            return self._send(500, "UserResetPasswordError: Token was not found")
        if isinstance(token, dict) and MODE == "vuln" and any(k != "$eq" for k in token):
            return self._send(500, "")
        self._send(200, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
