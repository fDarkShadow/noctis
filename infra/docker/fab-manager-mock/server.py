#!/usr/bin/env python3
"""Fab-manager GET /api/products mock (CVE-2026-146752).

FABMANAGER_MODE:
  vuln     the text after "amount-asc" reaches SQL: a zero divisor answers 500
  patched  the sort parameter is whitelisted: always 200
  broken   any sort value with appended text answers 500, whatever the divisor
  empty    vulnerable code but no published product
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FABMANAGER_MODE", "patched")
PRODUCTS = [] if MODE == "empty" else [{"id": 1, "name": "Arduino Uno", "slug": "arduino-uno"}]
ZERO = re.compile(r"^amount-asc,\(SELECT \d+/\(SELECT (0|\d+\*0)\)\)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, doc):
        body = json.dumps(doc, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/api/products":
            self._send(404, {"status": 404, "error": "Not Found"})
            return
        sort = parse_qs(url.query).get("sort", [""])[0]
        injected = "," in sort
        broken = injected and (MODE == "broken" or (MODE in ("vuln", "empty") and PRODUCTS and ZERO.match(sort)))
        if broken:
            self._send(500, {"status": 500, "error": "Internal Server Error"})
            return
        self._send(200, {"page": 1, "total_pages": 1 if PRODUCTS else 0, "page_size": 12,
                         "total_count": len(PRODUCTS), "data": PRODUCTS})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
