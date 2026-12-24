#!/usr/bin/env python3
"""WordPress with Everest Forms - Frontend Listing (CVE-2025-60210). Modes (EVFL_MODE): vuln, patched, asset (no readme, vulnerable asset version), libs (only bundled library versions), other (catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EVFL_MODE", "patched")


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
        elif path == "/wp-content/plugins/everest-forms-frontend-listing/readme.txt" and MODE in ("vuln", "patched"):
            version = "1.0.6" if MODE == "patched" else "1.0.5"
            self._send(200, "=== Everest Forms - Frontend Listing ===\nContributors: wpeverest\nStable tag: %s\n" % version)
        elif path == "/" and MODE in ("asset", "libs"):
            asset = ("assets/js/everest-forms-frontend-listing.min.js?ver=1.0.5" if MODE == "asset"
                     else "assets/js/select2/select2.min.js?ver=1.0.0")
            self._send(200, '<script src="/wp-content/plugins/everest-forms-frontend-listing/%s"></script>' % asset, "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
