#!/usr/bin/env python3
"""WordPress with User Registration & Membership (CVE-2025-2563). Modes (UR2563_MODE): vuln, patched, old (3.x, no membership module), other (catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("UR2563_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(200, "<html><body>Stable tag: 1.0</body></html>", "text/html")
        elif path == "/wp-content/plugins/user-registration/readme.txt" and MODE in ("vuln", "patched", "old"):
            version = {"patched": "4.1.2", "old": "3.2.0"}.get(MODE, "4.1.1")
            self._send(200, "=== User Registration & Membership ===\nContributors: WPEverest\nStable tag: %s\n" % version)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
