#!/usr/bin/env python3
"""ViArt CMS mock — /viart_shop/viart_shop.xml product descriptor.

VCM_MODE:
  vuln     descriptor reports Program_Version 3.6
  patched  descriptor reports Program_Version 4.1
  always   every request returns the 3.6 descriptor (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("VCM_MODE", "patched")
VERSION = "3.6" if MODE in ("vuln", "always") else "4.1"
XML = "<?xml version=\"1.0\"?><Program><Name>ViArt Shop PHP Shopping Cart</Name><Title>ViArt Shop PHP Shopping Cart</Title><Program_Version>%s</Program_Version></Program>" % VERSION


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "always" or p == "/viart_shop/viart_shop.xml":
            return self._send(200, XML)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
