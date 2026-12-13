#!/usr/bin/env python3
"""Drupal Coder module mock (HTTP 80 + HTTPS 443) — SA-CONTRIB-2016-039.

DRUPAL_CODER_MODE: vuln = coder_upgrade.run.php reachable and answers "file parameter is not set";
patched = 403 (module removed / script blocked).
DRUPAL_CODER_BASE: path prefix of the Drupal install (default empty).
DRUPAL_CODER_ECHO=1: every .php path under the module answers the same message (echo server).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("DRUPAL_CODER_MODE", "patched") == "vuln"
BASE = os.environ.get("DRUPAL_CODER_BASE", "")
ECHO = os.environ.get("DRUPAL_CODER_ECHO", "0") == "1"
SCRIPT = BASE + "/sites/all/modules/coder/coder_upgrade/scripts/coder_upgrade.run.php"
DIR = BASE + "/sites/all/modules/coder/coder_upgrade/scripts/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VULN and (path == SCRIPT or (ECHO and path.startswith(DIR))):
            self._send(200, "file parameter is not set")
        elif path == SCRIPT:
            self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
