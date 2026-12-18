#!/usr/bin/env python3
"""AVCON6 systems management platform page mock.

AVCONSMP_MODE
  vuln     PATH serves the product page; other paths 404
  patched  / serves an unrelated page
  echo     every path serves the product page (the absent-page control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AVCONSMP_MODE", "patched")
PAGE = '<html><head><title>AVCON6 systems management platform</title></head><body><a href="/client.exe">AVCON6 client download</a></body></html>'
PATH = '/'


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, PAGE)
        if self.path == PATH:
            return self._send(200, PAGE if MODE == "vuln" else "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
