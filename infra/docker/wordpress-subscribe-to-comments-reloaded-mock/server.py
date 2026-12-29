#!/usr/bin/env python3
"""Subscribe To Comments Reloaded (CVE-2024-31249). STCR_MODE: vuln, patched, nolog (220725, logging off), catchall (every path answers the same mail text)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("STCR_MODE", "patched")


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
        path = self.path.split("?")[0]
        log = "Date: 2026-12-27\n\nTo Email: someone@example.invalid\n\nFrom Email: blog@example.invalid\n"
        if MODE == "catchall":
            return self._send(200, log)
        if path == "/wp-content/plugins/subscribe-to-comments-reloaded/readme.txt":
            version = "240119" if MODE == "patched" else "220725"
            return self._send(200, "=== Subscribe To Comments Reloaded ===\nStable tag: " + version + "\n\n== Changelog ==\n\n= " + version + " =\n* notes\n")
        if MODE == "vuln" and path == "/wp-content/plugins/subscribe-to-comments-reloaded/utils/log.txt":
            return self._send(206 if self.headers.get("Range") else 200, log)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
