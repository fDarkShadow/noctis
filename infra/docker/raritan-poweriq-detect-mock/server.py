#!/usr/bin/env python3
"""Raritan Power IQ license listing mock (no CVE).

RPIQD_MODE
  vuln     GET /license/records redirects (302) to the login; the AJAX POST answers the license JSON
  open     GET /license/records answers the license JSON directly
  patched  /license/records answers 404
  partial  POST answers 200 JSON without the Power IQ feature (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("RPIQD_MODE", "patched")
LICENSES = '{"success":true,"records":[{"id":1,"feature":"Power IQ","count":50}]}'
OTHER = '{"success":true,"records":[{"id":1,"feature":"Other Product","count":5}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/license/records":
            if MODE == "vuln":
                return self._send(302, "", {"Location": "/login"})
            if MODE == "open":
                return self._send(200, LICENSES)
            if MODE == "partial":
                return self._send(302, "", {"Location": "/login"})
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if urlsplit(self.path).path == "/license/records":
            if MODE == "vuln" and self.headers.get("X-Requested-With") == "XMLHttpRequest":
                return self._send(200, LICENSES)
            if MODE == "partial":
                return self._send(200, OTHER)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
