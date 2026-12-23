#!/usr/bin/env python3
"""WordPress Events Manager version mock (CVE-2026-12987).

EM_MODE: vuln (7.3.6), patched (7.3.7), noreadme (7.3.6, readme blocked), libs (only bundled library assets) or
other (another plugin's readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.partition("?")[0]
        version = "7.3.7" if MODE == "patched" else "7.3.6"
        base = "/wp-content/plugins/events-manager"
        if path == base + "/readme.txt" and MODE not in ("noreadme", "libs"):
            name = "Other Calendar" if MODE == "other" else "Events Manager - Calendar, Bookings, Tickets, and more!"
            self._send(200, f"=== {name} ===\nStable tag: {version}\n\n== Description ==\nEvents.\n", "text/plain")
        elif path == "/" and MODE == "noreadme":
            self._send(200, f"<script src='{base}/includes/js/events-manager.js?ver={version}'></script>", "text/html")
        elif path == "/" and MODE == "libs":
            self._send(200, f"<script src='{base}/includes/external/flatpickr/flatpickr.js?ver=4.6.13'></script>",
                       "text/html")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
