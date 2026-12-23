#!/usr/bin/env python3
"""ActivityPub readme. Modes (AP_MODE): vuln (9.4.3), patched (9.4.4), first (8.0.0), before (7.9.1), catchall."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("AP_MODE", "patched")
READMES = {'vuln': '=== ActivityPub ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 9.4.3\nLicense: GPLv2\n\n== Description ==\n', 'patched': '=== ActivityPub ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 9.4.4\nLicense: GPLv2\n\n== Description ==\n', 'first': '=== ActivityPub ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 8.0.0\nLicense: GPLv2\n\n== Description ==\n', 'before': '=== ActivityPub ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 7.9.1\nLicense: GPLv2\n\n== Description ==\n'}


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
        if self.path.split("?")[0] == "/wp-content/plugins/activitypub/readme.txt" and MODE in READMES:
            return self._send(200, READMES[MODE], "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
