#!/usr/bin/env python3
"""Mock of the Capella theme stylesheet (CVE-2025-15688). patched: a release above 2.5.5.

CAPELLA_MODE: vuln, patched, other (a different product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CAPELLA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/themes/capella/style.css":
            return self._send(404, "Not Found")
        name, author, version = "Capella", "ThemeGoods", "2.5.5" if MODE == "vuln" else "2.6"
        if MODE == "other":
            name, author, version = "Capella Lite", "Someone Else", "1.0"
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\nbody{}\n" % (name, author, version), "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
