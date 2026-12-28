#!/usr/bin/env python3
"""WordPress with EditionGuard for WooCommerce: woo_ed_error is printed inside a script block (CVE-2025-23452).

EG_MODE: vuln (parameter printed raw), patched (escaped), echo (every URL answers 200 and repeats the request),
other (another product).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, body):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, self.path + "\n" + body)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        value = parse_qs(url.query).get("woo_ed_error", [""])[0]
        if url.path != "/" or not value:
            return self._send(200, "<html><body>Home</body></html>")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<script>parent.editionguard_response_error('%s')</script>" % value)

    def do_GET(self):
        self._route("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(self.rfile.read(length).decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
