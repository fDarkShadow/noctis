#!/usr/bin/env python3
"""Kazaa / Morpheus peer-to-peer server exposed mock (no CVE).

GET /

KAZAA_MODE
  vuln     every reply carries X-Kazaa-Username: noctis-user
  patched  the page is not served (404)
  empty    X-Kazaa-Username header present but empty (no finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("KAZAA_MODE", "patched")
PAGE = "<html></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, user=None):
        body = body.encode()
        self.send_response(code)
        if user is not None:
            self.send_header("X-Kazaa-Username", user)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln":
            return self._send(404, "Not found", user="noctis-user")
        if MODE == "empty":
            return self._send(200, PAGE, user="")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
