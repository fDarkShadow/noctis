#!/usr/bin/env python3
"""Shopper collection products route mock.

SHOPPER_MODE: vuln, patched (version 3.2.6, the injection is refused), blocked (vulnerable version, the
injectable route answers 403: version branch only), absent (plugin not installed).
SHOPPER_COLUMNS: column count of the products table (10 in 2.x, which is titled Shopper.com).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SHOPPER_MODE", "patched")
VERSION = "3.2.6" if MODE == "patched" else "3.2.5"


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, post):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "absent":
            return self._send(404, "Not found", "text/plain")
        if url.path in ["/wp-content/plugins/shopper/" + f for f in ('README.txt',)]:
            return self._send(200, os.environ.get("SHOPPER_TITLE", "=== Shopper  - Affiliate Link Management, 25000+ Brand Partnerships ===") + "\nStable tag: %s\n" % os.environ.get("SHOPPER_VERSION", VERSION), "text/plain")
        route = query.get("rest_route", [""])[0]
        if route == "/shopper/v1/collectionproducts/":
            if MODE == "blocked":
                return self._send(403, '{"code":"rest_forbidden"}')
            value = query.get("collctn_id", [""])[0]
            m = re.match(r'[^"]*" UNION SELECT ([^ ]+) -- ', value)
            if MODE == "vuln" and m and len(m.group(1).split(",")) == int(os.environ.get("SHOPPER_COLUMNS", "13")):
                a, b = m.group(1).split(",")[4].split("*")
                return self._send(200, json.dumps([{"id": "1", "product_title": str(int(a) * int(b))}], separators=(",", ":")))
            return self._send(200, "[]")
        return self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._handle(b"")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)))


if __name__ == "__main__":
    serve(Handler, Server)
