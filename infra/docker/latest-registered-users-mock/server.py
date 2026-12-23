#!/usr/bin/env python3
"""WordPress with Latest Registered Users 1.4: readme and admin-post.php.

LRU_MODE=vuln hooks my_simple_form for visitors (200, empty body); patched rejects it with 400.
LRU_ANSWER=all answers 200 to any action, LRU_VERSION overrides the readme version.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LRU_MODE", "patched") == "vuln"
ALL = os.environ.get("LRU_ANSWER") == "all"
NOHOOK = os.environ.get("LRU_ANSWER") == "none"
VERSION = os.environ.get("LRU_VERSION", "1.4" if VULN else "1.5")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/latest-registered-users/readme.txt":
            self._send(200, f"=== Latest Registered Users ===\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self._body())
        if urlsplit(self.path).path != "/wp-admin/admin-post.php" or NOHOOK:
            self._send(404, "Not found", "text/plain")
        elif ALL or (VULN and form.get("action") == ["my_simple_form"]):
            self._send(200, "")
        else:
            self._send(400, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
