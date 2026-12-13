#!/usr/bin/env python3
"""WordPress Photocrati theme ecomm-sizes.php prod_id XSS mock (CVE-2014-100016).

PHOTOCRATI100016_MODE:
  vuln     <dir>/photocrati-gallery/ecomm-sizes.php prints "prod_id" unencoded
  patched  "prod_id" is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with the cart marker
PHOTOCRATI100016_DIR: theme folder, default /wp-content/themes/photocrati-theme; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHOTOCRATI100016_MODE", "patched")
DIR = os.environ.get("PHOTOCRATI100016_DIR", "/wp-content/themes/photocrati-theme").rstrip("/")
PAGE = ('<html><body><h1>Add To Shopping Cart</h1><form><input type="hidden" name="prod_id" value="%s"></form></body></html>')
SCRIPT = DIR + "/photocrati-gallery/ecomm-sizes.php"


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("prod_id", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, PAGE % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
