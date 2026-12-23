#!/usr/bin/env python3
"""Aptsys gemscms getCashiers (CVE-2025-52026). Modes (GEMS_MODE): vuln, patched (login required), other (same hash-bearing JSON for any path)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GEMS_MODE", "patched")

ACCOUNTS = ('[{"cashier_name":"Test Cashier","username":"cashier1","email":"cashier1@example.invalid",'
            '"password":"0123456789abcdef0123456789abcdef"}]')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if MODE == "other":
            self._send(200, ACCOUNTS, "application/json")
        elif self.path == "/srvs/membersrv/getCashiers":
            if MODE == "vuln":
                self._send(200, ACCOUNTS, "application/json")
            else:
                self._send(401, '{"error":"unauthorized"}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
