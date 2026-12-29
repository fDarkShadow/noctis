#!/usr/bin/env python3
"""TechStore mock for CVE-2025-66845: GET /user_name?id=.

TECHSTORE_MODE: vuln (value written as is), patched (value HTML-encoded), other (an unrelated page that echoes it).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TECHSTORE_MODE", "patched")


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
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("id", [""])[0]
        if url.path != "/user_name" or not value:
            self._send(404, "Not found", "text/plain")
            return
        if MODE == "other":
            self._send(200, "<p>No result for " + value + "</p>")
            return
        if MODE != "vuln":
            value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self._send(200, "<h1>User Information</h1><p>Searching for user: " + value + "</p><p>Invalid user ID format</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
