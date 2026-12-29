#!/usr/bin/env python3
"""FuguHub public About page mock (CVE-2025-65790).

FUGU_MODE
  vuln     FuguHub 8.5
  patched  FUGU_VERSION (default 9.0), a release outside the affected range
  other    another product whose About page mentions FuguHub in its text
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("FUGU_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/rtl/about.lsp":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<html><head><title>About</title></head><body><h2>About us</h2>We moved away from FuguHub 8.1.</body></html>")
        version = "8.5" if MODE == "vuln" else os.environ.get("FUGU_VERSION", "9.0")
        self._send(200, "<html><head><title>About</title></head><body><h2>FuguHub " + version + "</h2></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
