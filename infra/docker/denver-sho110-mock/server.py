#!/usr/bin/env python3
"""Denver SHO-110 port 8001 snapshot service mock (CVE-2021-47796).

SHO_MODE
  vuln     /snapshot returns a JPEG
  patched  /snapshot asks for credentials
  blanket  every path returns a JPEG (must not be reported)
  html     /snapshot returns an HTML page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SHO_MODE", "patched")
JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffd9")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", auth=False):
        self.send_response(code)
        if auth:
            self.send_header("WWW-Authenticate", 'Basic realm="camera"')
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "blanket" or (MODE == "vuln" and path == "/snapshot"):
            return self._send(200, JPEG, "image/jpeg")
        if path == "/snapshot":
            if MODE == "html":
                return self._send(200, b"<html>snapshot</html>", "text/html")
            return self._send(401, b"Unauthorized", auth=True)
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
