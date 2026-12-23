#!/usr/bin/env python3
"""Daptin list endpoint (CVE-2026-77367), answers copied from daptin/daptin v0.12.29 / v0.12.30.

DAPTIN_SORT_MODE: vuln (SQLite), mysql and postgres (other database wording, vulnerable), patched, other (no such API).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DAPTIN_SORT_MODE", "patched")
ERRORS = {
    "vuln": "no such column: world.{0}",
    "mysql": "Error 1054 (42S22): Unknown column 'world.{0}' in 'order clause'",
    "postgres": "pq: column world.{0} does not exist",
    "patched": "table [world] invalid sort column [{0}]",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        sort = parse_qs(url.query).get("sort", [""])[0]
        if MODE == "other" or url.path != "/api/world" or not sort:
            self._send(404, '{"message":"Not found"}')
        else:
            error = ERRORS[MODE].format(sort)
            self._send(500, json.dumps({"errors": [{"status": "500", "title": error}]}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
