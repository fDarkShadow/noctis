#!/usr/bin/env python3
"""BoltWire index.php p parameter XSS mock (CVE-2013-2651).

BOLTWIRE_MODE:
  vuln     <dir>/index.php prints the (twice URL-decoded) p parameter unencoded
  patched  p is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with the BoltWire home-page markers
BOLTWIRE_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BOLTWIRE_MODE", "patched")
DIR = os.environ.get("BOLTWIRE_DIR", "").rstrip("/")
HOME = ("<html><head><title>BoltWire: Main</title></head><body><h1>Radical Results!</h1>"
        "<p>%s</p></body></html>")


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
            self._send(200, HOME % " ".join(unquote(v) for v in params.values()))
            return
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        page = unquote(params.get("p", ""))
        if MODE != "vuln":
            page = html.escape(page)
        self._send(200, HOME % page)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
