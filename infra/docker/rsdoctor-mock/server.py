#!/usr/bin/env python3
"""Rsdoctor report server (CVE-2026-61782)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("RSDOCTOR_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/index.html":
            self._send(200, '<!DOCTYPE html><html><head><title>Rsdoctor</title></head><body></body></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/data/key":
            self._send(404, "Not found")
        elif not VULN and self.headers.get("Origin"):
            self._send(403, "")
        else:
            self._send(200, '{"cpu":"(4) x64","memory":"14 GB / 15 GB","nodeVersion":"22.24.0"}',
                       "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
