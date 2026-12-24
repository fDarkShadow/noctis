#!/usr/bin/env python3
"""WordPress with the Zagg theme (CVE-2025-4200). Modes (ZAGG_MODE): vuln, patched, other (catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ZAGG_MODE", "patched")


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
            self._send(200, "<html><body>Version: 1.0</body></html>", "text/html")
        elif path == "/wp-content/themes/bw-zagg/style.css" and MODE in ("vuln", "patched"):
            version = "1.4.2" if MODE == "patched" else "1.4.1"
            self._send(200, "/*\nTheme Name: Zagg\nAuthor: BZOTheme\nVersion: %s\n" % version)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
