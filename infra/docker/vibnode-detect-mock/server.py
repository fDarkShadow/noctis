#!/usr/bin/env python3
"""PRUFTECHNIK VIBNODE mock (no CVE).

VIBDET_MODE
  vuln     GET / -> 401 with Basic realm="VibNode"
  patched  404
  echo     401 with another realm (FP guard)
  partial  200 page that only names VibNode (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("VIBDET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            return self._auth("VibNode")
        if MODE == "echo":
            return self._auth("Camera")
        if MODE == "partial":
            return self._send(200, "<html><title>VibNode</title></html>")
        self._send(404, "Not found")

    def _auth(self, realm):
        body = b"Unauthorized"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="%s"' % realm)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
