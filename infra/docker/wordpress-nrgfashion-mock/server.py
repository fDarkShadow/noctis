#!/usr/bin/env python3
"""Mock of the The Fashion theme stylesheet (CVE-2025-31052). patched: a later release.

NRGFASHION_MODE: vuln, patched, other (a different product in the same folder)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NRGFASHION_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/themes/nrgfashion/style.css":
            return self._send(404, "Not Found")
        name, author, version = "The Fashion", "ThemeTon", "1.4.4" if MODE == "vuln" else "1.4.5"
        if MODE == "other":
            name, author, version = "Another Theme", "Someone", "1.0"
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\nbody{}\n" % (name, author, version),
                   "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
