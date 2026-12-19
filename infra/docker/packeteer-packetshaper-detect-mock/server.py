#!/usr/bin/env python3
"""Packeteer/Blue Coat PacketShaper web management interface detection mock (no CVE).

GET /login.htm

PSHAPER_MODE
  vuln     the product page is served on /login.htm
  patched  the page is not served (404)
  echo     every path returns the page (the control request must suppress it)
  partial  200 generic page without the product markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PSHAPER_MODE", "patched")
PAGE = "<html><head><title>PacketShaper Login</title></head><body><h1>PacketShaper 9500</h1></body></html>"
HEADERS = {"Server": "httpd/1.4", "Set-Cookie": "PScfgstr=0123456789; path=/"}
CODE = 200


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo" or (MODE == "vuln" and path == "/login.htm"):
            return self._send(CODE, PAGE, HEADERS)
        if MODE == "partial" and path == "/login.htm":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
