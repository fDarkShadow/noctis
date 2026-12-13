#!/usr/bin/env python3
"""SGX-SP Final shop.cgi banner mock (CVE-2010-3926).

SGX_MODE:
  vuln     <dir>/shop.cgi shows "SGX-SPF Ver10.09"
  patched  <dir>/shop.cgi shows "SGX-SPF Ver11.00"
  other    <dir>/shop.cgi is some other shopping cart (no SGX-SPF banner)
SGX_DIR: install folder, default "/SPF"; other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SGX_MODE", "patched")
DIR = os.environ.get("SGX_DIR", "/SPF")
BANNER = {
    "vuln": "SGX-SPF Ver10.09",
    "patched": "SGX-SPF Ver11.00",
    "other": "Generic Shop Ver1.0",
}.get(MODE, "SGX-SPF Ver11.00")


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
        if self.path.split("?")[0] == DIR + "/shop.cgi":
            self._send(200, "<html><body><h1>Shop</h1><address>%s</address></body></html>" % BANNER)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
