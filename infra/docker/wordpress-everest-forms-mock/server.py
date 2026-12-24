#!/usr/bin/env python3
"""WordPress with the Everest Forms readme (CVE-2026-115483). Modes (EVF_MODE): vuln, patched, other (unrelated catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EVF_MODE", "patched")
VERSION = os.environ.get("EVF_VERSION") or ("3.6.3" if MODE == "vuln" else "3.6.4")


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
        if MODE == "other":
            self._send(200, "<html><body>Stable tag: 1.0</body></html>", "text/html")
        elif self.path == "/wp-content/plugins/everest-forms/readme.txt":
            title = os.environ.get("EVF_TITLE") or "Everest Forms - Contact Form"
            self._send(200, "=== %s ===\nContributors: wpeverest\nStable tag: %s\n" % (title, VERSION))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
