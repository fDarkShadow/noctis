#!/usr/bin/env python3
"""Advantech SaaS Composer mock: /displays/<name>.json whose name reaches the database.

COMPOSER_MODE=vuln runs pg_sleep(N) found in the name for organisation 2; patched answers at once.
COMPOSER_DELAY=<seconds> delays every reply, COMPOSER_FIXED=<seconds> delays any request holding pg_sleep
by a fixed time.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("COMPOSER_MODE", "patched") == "vuln"
DELAY = float(os.environ.get("COMPOSER_DELAY", "0"))
FIXED = float(os.environ.get("COMPOSER_FIXED", "0"))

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
        url = urlsplit(self.path)
        name = unquote(url.path)
        if not name.startswith("/displays/"):
            self._send(404, "Not found", "text/plain")
            return
        time.sleep(DELAY)
        sleep = re.search(r"pg_sleep\((\d+)\)", name)
        if sleep and FIXED:
            time.sleep(FIXED)
        elif sleep and VULN and parse_qs(url.query).get("org_id") == ["2"]:
            time.sleep(int(sleep.group(1)))
        self._send(404, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
