#!/usr/bin/env python3
"""Video Gallery (smart-grid-gallery) readme. Modes (SGG_MODE): vuln, patched, first (1.0.2, short title), other (another title), catchall."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SGG_MODE", "patched")
READMES = {'vuln': '=== Video Gallery - Vimeo and YouTube Gallery ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.1.7\nLicense: GPLv2\n\n== Description ==\n', 'patched': '=== Video Gallery - Vimeo and YouTube Gallery ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.1.8\nLicense: GPLv2\n\n== Description ==\n', 'other': '=== Video Gallery Pro ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.0.0\nLicense: GPLv2\n\n== Description ==\n', 'first': '=== Video Gallery ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.0.2\nLicense: GPLv2\n\n== Description ==\n'}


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

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html><title>Home</title><body>Stable tag: 1.0.0</body></html>")
        if self.path.split("?")[0] == "/wp-content/plugins/smart-grid-gallery/readme.txt" and MODE in READMES:
            return self._send(200, READMES[MODE], "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
