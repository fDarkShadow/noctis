#!/usr/bin/env python3
"""Vicon Industries (IQinVision) network camera detection mock (no CVE).

GET / and /appletvid.html

VICONCD_MODE
  vuln     200 with "Server: IQinVision Embedded"
  alt      200 without that header: IQ title + IQinVision author meta tag
  patched  nothing served (404)
  partial  200 generic page; "IQ" only in the text, no title/header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("VICONCD_MODE", "patched")
CAM = '<html><head><title>IQeye 7</title><meta name="author" content="IQinVision"></head><body>IQeye 7 Series V4.1</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code)
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/appletvid.html"):
            if MODE == "vuln":
                return self._send(200, "<html><body>camera</body></html>", "IQinVision Embedded 1.0")
            if MODE == "alt":
                return self._send(200, CAM)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head><body>IQ test</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
