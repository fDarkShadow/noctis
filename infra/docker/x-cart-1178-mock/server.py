#!/usr/bin/env python3
"""X-Cart category_id parameter XSS mock (CVE-2015-1178).

XCART_MODE:
  vuln     <dir>/cart.php prints category_id raw in the page
  patched  category_id is HTML-encoded
  echo     catch-all: every path prints the product page with category_id raw
XCART_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XCART_MODE", "patched")
DIR = os.environ.get("XCART_DIR", "").rstrip("/")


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
        i = parse_qs(parts.query).get("category_id", [""])[0]
        if MODE == "echo" or parts.path == DIR + "/cart.php":
            if MODE == "patched":
                i = html.escape(i)
            self._send(200, '<html><head><title>X-Cart</title></head><body><p>Category: %s</p></body></html>' % i)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
