#!/usr/bin/env python3
"""Mbedthis AppWeb TRACE mock (CVE-2007-3008).

APPWEB_MODE:
  vuln     GET /doc/product/index.html -> AppWeb page; TRACE echoes the request (200)
  patched  same page; TRACE answers 405
  echo     honeypot: no AppWeb page, 200 + echo for every method and path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APPWEB_MODE", "patched")
PAGE = "<html><head><title>Mbedthis AppWeb Documentation</title></head><body>AppWeb</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _echo(self):
        hdrs = "".join("%s: %s\r\n" % kv for kv in self.headers.items())
        self._send(200, "%s %s %s\r\n%s" % (self.command, self.path, self.request_version, hdrs),
                   "message/http")

    def do_GET(self):
        if MODE == "echo":
            return self._echo()
        if self.path == "/doc/product/index.html":
            return self._send(200, PAGE)
        self._send(404, "<html><body>Not Found</body></html>")

    def do_TRACE(self):
        if MODE in ("vuln", "echo"):
            return self._echo()
        self._send(405, "<html><body>Method Not Allowed</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
