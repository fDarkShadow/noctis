#!/usr/bin/env python3
"""WordPress with Everest Forms Pro (CVE-2026-3300). Modes (EVFP_MODE): vuln, patched, asset (no readme, vulnerable asset version), libs (only bundled library versions), other (catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EVFP_MODE", "patched")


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            self._send(200, "<html><body>Stable tag: 1.0</body></html>", "text/html")
        elif url.path == "/wp-content/plugins/everest-forms-pro/readme.txt" and MODE in ("vuln", "patched"):
            version = "1.9.13" if MODE == "patched" else "1.9.12"
            self._send(200, "=== Everest Forms Pro ===\nContributors: wpeverest\nStable tag: %s\n" % version)
        elif url.path == "/" and MODE in ("asset", "libs"):
            asset = ("assets/js/frontend/everest-forms-pro.min.js?ver=1.9.12" if MODE == "asset"
                     else "assets/js/select2/select2.min.js?ver=1.0.0")
            self._send(200, '<script src="/wp-content/plugins/everest-forms-pro/%s"></script>' % asset, "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
