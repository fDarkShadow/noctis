#!/usr/bin/env python3
"""Syncrify backup server web interface detection mock (no CVE).

GET /app?operation=about

SYNCRIFYD_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SYNCRIFYD_MODE", "patched")
PAGE = "<html><head><title>Syncrify</title></head><body><h1>Syncrify</h1><p>Fast incremental backup</p><p>Synametrics Technologies, Inc.</p><p>Version: 2.1 - build 420</p></body></html>"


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
        path = self.path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/app?operation=about":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
