#!/usr/bin/env python3
"""security.txt mock.

STX_MODE:
  vuln     /.well-known/security.txt serves a Contact/Expires file as text/plain
  legacy   only the legacy /security.txt serves it
  patched  no security.txt (404)
  always   every path answers 200 text/html with the words Contact: and Expires: (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("STX_MODE", "patched")
FILE = b"Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00.000Z\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "always":
            return self._send(200, b"<html>Contact: x Expires: y</html>", "text/html")
        if (MODE == "vuln" and self.path == "/.well-known/security.txt") or (MODE == "legacy" and self.path == "/security.txt"):
            return self._send(200, FILE, "text/plain; charset=utf-8")
        self._send(404, b"Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
