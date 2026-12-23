#!/usr/bin/env python3
"""Feedbin login page and API v2 (CVE-2026-65319), modelled on feedbin/feedbin 739884a and commit 04b89b8.

FEEDBIN_MODE: vuln, patched or other (an unrelated API answering the same codes).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FEEDBIN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        api = self.headers.get("Host", "").startswith("api.")
        challenge = [("WWW-Authenticate", 'Basic realm="Application"')]
        if not api and self.path == "/login":
            name = "Acme" if MODE == "other" else "Feedbin"
            self._send(200, f"<html><body><h1>Sign in to {name}</h1></body></html>")
        elif api and self.path == "/v2/entries.json":
            self._send(401, "HTTP Basic: Access denied.\n", "text/plain", challenge)
        elif api and self.path == "/v2/entries/0/text" and MODE == "patched":
            self._send(401, "HTTP Basic: Access denied.\n", "text/plain", challenge)
        else:
            self._send(404, "The page you were looking for doesn't exist.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
