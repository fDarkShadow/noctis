#!/usr/bin/env python3
"""PHProxy index.php error XSS mock (CVE-2004-2604).

PHPROXY2604_MODE:
  vuln     <dir>/index.php prints error unencoded in the page
  patched  error is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a PHProxy mention
PHPROXY2604_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPROXY2604_MODE", "patched")
DIR = os.environ.get("PHPROXY2604_DIR", "").rstrip("/")
PAGE = ("<html><head><title>PHProxy</title></head><body><h2>PHProxy</h2>"
        "<p>Error: %s</p></body></html>")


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
            self._send(200, "<html><body>PHProxy %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("error", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, PAGE % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
