#!/usr/bin/env python3
"""Grandstream GXP IP phone web interface detection mock (no CVE).

GET /cgi-bin/login

GGXP_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GGXP_MODE", "patched")
PAGE = "<html><body>login</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if getattr(self, "_gx", False):
            self.send_header("Server", "Grandstream GXP1610 1.0.4.6")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        self._gx = MODE in ("vuln", "echo") and (MODE == "echo" or path == "/cgi-bin/login")
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/cgi-bin/login":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
