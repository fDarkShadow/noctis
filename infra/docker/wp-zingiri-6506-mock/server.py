#!/usr/bin/env python3
"""WordPress Zingiri Web Shop plugin page parameter XSS mock (CVE-2012-6506).

ZING_MODE:
  vuln     <dir>/?page=X prints X raw inside the page markup of the shop
  patched  X is HTML-encoded
  echo     catch-all: every path prints page raw
ZING_DIR: WordPress folder, default "/wordpress"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZING_MODE", "patched")
DIR = os.environ.get("ZING_DIR", "/wordpress")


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
        if MODE != "echo" and parts.path.rstrip("/") != DIR.rstrip("/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        page = parse_qs(parts.query).get("page", [""])[0]
        if MODE == "patched":
            page = html.escape(page)
        self._send(200, '<html><head><title>My shop</title></head><body><form action="?page=%s"></form>'
                   "<p>Powered by Zingiri Web Shop</p></body></html>" % page)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
