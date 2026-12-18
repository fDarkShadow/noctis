#!/usr/bin/env python3
"""Lexmark MarkVision Enterprise web interface detected mock (no CVE).

MVED_MODE
  vuln     the About page carries the markers and a version
  patched  nothing answers (404)
  echo     every path answers with the About page (honeypot; the control must suppress it)
  nover    About page without a version number (version must read unknown)
  partial  200 page with the title but without the word MarkVision (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MVED_MODE", "patched")
PAGE = "<html><head><title>About Information</title></head><body><p>MarkVision Enterprise 2.1.0</p><p>Build 1234</p></body></html>"
NOVER = PAGE.replace(" 2.1.0", "")
PARTIAL = "<html><head><title>About Information</title></head><body><p>Product</p></body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/mve/help/en/inventory/am_about.html":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "nover":
                return self._send(200, NOVER)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
