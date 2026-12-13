#!/usr/bin/env python3
"""SilverStream mock — GET /SilverStream directory listing.

SS_MODE:
  vuln     /SilverStream returns the generated directory listing
  patched  /SilverStream answers 404
  always   every request returns the listing (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SS_MODE", "patched")
PAGE = "<html><head><title>Index of SilverStream</title></head><body><ul><li><a href=\"/SilverStream/Pages\">/Pages</a></li></ul></body></html>"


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
        p = urlsplit(self.path).path
        if MODE == "always" or (MODE == "vuln" and p == "/SilverStream"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
