#!/usr/bin/env python3
"""Octavo CMS admin/viewer.php src XSS mock (CVE-2014-4331).

OCTAVO_MODE: vuln (src printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
OCTAVO_BASE: Octavo base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OCTAVO_MODE", "patched")
BASE = os.environ.get("OCTAVO_BASE", "").rstrip("/")
SCRIPT = BASE + "/admin/viewer.php"
LOGIN = BASE + "/admin/login.php"
PAGE = "<html><head><title>Octavo Content Management</title></head><body><h1>Octavo Content Management</h1>%s</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, PAGE % " ".join(params.values()))
            return
        if parts.path == LOGIN:
            self._send(200, PAGE % "<form>login</form>")
            return
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = params.get("src", "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, PAGE % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
