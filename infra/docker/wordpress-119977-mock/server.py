#!/usr/bin/env python3
"""Mock for CVE-2026-119977.
Modes (WP_MODE): vuln (7.1.3), patched (7.1.4), branch (6.8.12, fixed older branch), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
VERSIONS = {"vuln": "7.1.3", "patched": "7.1.4", "branch": "6.8.12"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE in VERSIONS and self.path == "/":
            return self._send(200, '<html><head><meta name="generator" content="WordPress %s" /></head></html>'
                              % VERSIONS[MODE])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
