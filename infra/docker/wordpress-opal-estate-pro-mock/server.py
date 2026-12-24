#!/usr/bin/env python3
"""Opal Estate Pro version mock (CVE-2025-6934).

OPAL_MODE
  vuln     readme announces 1.7.5
  patched  readme announces 1.7.6
  other    another plugin's readme under the same path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("OPAL_MODE", "patched")
BASE = "/wp-content/plugins/opal-estate-pro/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "readme.txt" and MODE in ("vuln", "patched", "other"):
            name = "Another Plugin" if MODE == "other" else "Opal Estate Pro"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.7.6" if MODE == "patched" else "1.7.5"), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
