#!/usr/bin/env python3
"""macOS .DS_Store mock — GET /.DS_Store (CVE-2016-1776, CVE-2018-6470).

DSSTORE_MODE:
  vuln      /.DS_Store serves a DS_Store file (header 00 00 00 01 "Bud1")
  patched   dot-files are denied (404)
  catchall  every path returns the DS_Store bytes — catch-all server (no finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DSSTORE_MODE", "patched")
BODY = b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00\x00\x00\x08\x00\x00\x00\x10\x00index.html\x00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "vuln" and path == "/.DS_Store":
            self._send(200, BODY, "application/octet-stream")
        elif MODE == "catchall":
            self._send(200, BODY, "application/octet-stream")
        elif path == "/":
            self._send(200, "<html><body>It works</body></html>")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
