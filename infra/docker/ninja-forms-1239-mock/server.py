#!/usr/bin/env python3
"""Ninja Forms submissions token refresh (CVE-2026-1239). NF_REFRESH: open | token | none."""
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True).items()}

VERSION = os.environ.get("NF_VERSION", "3.14.2")
REFRESH = os.environ.get("NF_REFRESH", "token")
README = ("=== Ninja Forms - The Contact Form Builder That Grows With You ===\nStable tag: %s\n\n"
          "== Changelog ==\n\n= %s =\n* Release.\n") % (VERSION, VERSION)
HIDE_README = os.environ.get("NF_NO_README") == "1"


class Handler(Base):
    def do_GET(self):
        if self.path.split("?")[0] == "/wp-content/plugins/ninja-forms/readme.txt" and not HIDE_README:
            return self._send(200, README, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        self._form()
        if self.path != "/?rest_route=/ninja-forms-views/token/refresh" or REFRESH == "none":
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if REFRESH == "open":
            return self._send(403, '{"code":"invalid_request","message":"Request must come from a valid page with '
                              'submissions table block","data":{"status":403}}', "application/json")
        self._send(401, '{"code":"missing_token","message":"A valid token is required for refresh.",'
                   '"data":{"status":401}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
