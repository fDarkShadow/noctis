#!/usr/bin/env python3
"""Exponent CMS search src XSS mock (CVE-2014-6635).

EXPONENT6635_MODE:
  vuln     <dir>/index.php (POST) prints src unencoded in the search form
  patched  src is HTML-encoded
  echo     honeypot: every path prints every submitted value unencoded, with an Exponent mention
EXPONENT6635_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("EXPONENT6635_MODE", "patched")
DIR = os.environ.get("EXPONENT6635_DIR", "").rstrip("/")
PAGE = ('<html><head><meta name="Generator" content="Exponent Content Management System - v2.3.0" />'
        "<title>Exponent - Search</title></head><body>"
        '<form><input name="src" type="hidden" value="%s"></form></body></html>')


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

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        params = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        path = urlsplit(self.path).path
        if MODE == "echo":
            self._send(200, "<html><body>Exponent %s</body></html>" % " ".join(params.values()))
            return
        if path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("src", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, PAGE % value)

    def do_GET(self):
        self._send(200 if MODE == "echo" else 404, "<html><body>Exponent</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
