#!/usr/bin/env python3
"""Beward IP camera unauthenticated image mock.

BEWARD_MODE:
  vuln     /cgi-bin/view/image returns a JPEG without login
  patched  /cgi-bin/view/image answers 401
  echo     honeypot: every path returns a JPEG
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BEWARD_MODE", "patched")
JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffd9")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, JPEG, "image/jpeg")
        if p == "/cgi-bin/view/image":
            if MODE == "vuln":
                return self._send(200, JPEG, "image/jpeg")
            return self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
