#!/usr/bin/env python3
"""ONLYOFFICE Docs WordPress plugin mock for CVE-2025-6380.
Modes (ONLYOFFICE_MODE): vuln (2.2.0), patched (2.3.0), first (1.1.0), before (1.0.5), other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ONLYOFFICE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/onlyoffice/readme.txt":
            if MODE == "other":
                self._send(200, "=== Other Docs ===\nStable tag: 2.0.0\n", "text/plain")
                return
            version = {"vuln": "2.2.0", "first": "1.1.0", "before": "1.0.5"}.get(MODE, "2.3.0")
            # Releases up to 1.1.0 title their readme without "Docs".
            title = "ONLYOFFICE" if MODE in ("first", "before") else "ONLYOFFICE Docs"
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n= %s =\n" % (title, version, version),
                       "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
