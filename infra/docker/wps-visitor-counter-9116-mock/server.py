#!/usr/bin/env python3
"""WordPress with WPS Visitor Counter (CVE-2025-9116). Modes (WPSVC_MODE): vuln (Stable tag trunk), vuln148, patched (1.4.9), other (another plugin's readme), catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WPSVC_MODE", "patched")
TAGS = {"vuln": "trunk", "vuln148": "1.4.8", "patched": "1.4.9"}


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
        if MODE == "catchall":
            self._send(200, "<html><body>Stable tag: trunk</body></html>", "text/html")
        elif path == "/wp-content/plugins/wps-visitor-counter/readme.txt" and MODE in TAGS:
            self._send(200, "=== WPS Visitor Counter ===\nStable tag: %s\n" % TAGS[MODE])
        elif path == "/wp-content/plugins/wps-visitor-counter/readme.txt" and MODE == "other":
            self._send(200, "=== Another Counter ===\nStable tag: trunk\n")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
