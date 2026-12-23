#!/usr/bin/env python3
"""Fiber Admin readme (CVE-2026-121491). Modes: vuln (4.0.0), patched (4.0.1), old (3.0.0, before the flaw), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FIBER_ADMIN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/wp-content/plugins/fiber-admin/readme.txt":
            return self._send(404, "Not found")
        name = "Some Other Plugin" if MODE == "other" else "Fiber Admin"
        version = {"patched": "4.0.1", "old": "3.0.0"}.get(MODE, "4.0.0")
        self._send(200, "=== %s ===\nContributors: daomapsieucap\nStable tag: %s\n" % (name, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
