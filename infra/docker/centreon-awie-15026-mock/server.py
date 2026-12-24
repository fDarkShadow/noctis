#!/usr/bin/env python3
"""Centreon AWIE import script and platform versions API (CVE-2025-15026).

AWIE_MODE: vuln (launchImport.php runs without a session), vuln_root (same, installed at the web
root), patched (authentication required, AWIE 25.10.2), version (script blocked, AWIE 25.10.1 in the
versions API), catchall (every path answers "File is empty"), noawie (module absent).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AWIE_MODE", "patched")
PREFIX = "" if MODE == "vuln_root" else "/centreon"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, '{"error":"File is empty"}')
        if self.path == PREFIX + "/modules/centreon-awie/core/launchImport.php":
            if MODE in ("vuln", "vuln_root"):
                return self._send(200, '{"error":"File is empty"}')
            if MODE == "patched":
                return self._send(200, '{"error":"Authentication required"}')
        self._send(404, "Not found")

    def do_GET(self):
        if MODE in ("patched", "version") and self.path == "/centreon/api/latest/platform/versions":
            v = "25.10.2" if MODE == "patched" else "25.10.1"
            return self._send(200, '{"web":{"version":"25.10.1"},"modules":{"centreon-awie":{"version":"%s"}}}' % v,
                              "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
