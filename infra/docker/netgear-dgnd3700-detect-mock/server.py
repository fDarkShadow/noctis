#!/usr/bin/env python3
"""NETGEAR DGND3700 Router Detection mock (no CVE).

GET /

NGG_MODE
  vuln     HTTP 401 with WWW-Authenticate: Basic realm="NETGEAR DGND3700"
  patched  HTTP 401 with another realm
  other    HTTP 200 carrying the realm text in the body only (no header): FP guard
  open     HTTP 200 with the realm header (not a challenge): FP guard
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NGG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, realm=None):
        body = body.encode()
        self.send_response(code)
        if realm:
            self.send_header("WWW-Authenticate", 'Basic realm="%s"' % realm)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            return self._send(401, "Unauthorized", "NETGEAR DGND3700")
        if MODE == "open":
            return self._send(200, "ok", "NETGEAR DGND3700")
        if MODE == "other":
            return self._send(200, "<html>NETGEAR DGND3700</html>")
        self._send(401, "Unauthorized", "Router Login")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
