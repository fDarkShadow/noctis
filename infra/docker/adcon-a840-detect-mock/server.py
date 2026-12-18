#!/usr/bin/env python3
"""Adcon A840 Telemetry Gateway page mock.

ADCON_MODE
  vuln     / serves the product page; other paths 404
  patched  / serves an unrelated page
  echo     every path serves the product page (the absent-page control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ADCON_MODE", "patched")
PAGE = '<html><body><h1>Welcome to the A840 Telemetry Gateway</h1><p>Release 4.7.1, build 12</p></body></html>'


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
        if self.path == "/":
            return self._send(200, PAGE if MODE == "vuln" else "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
