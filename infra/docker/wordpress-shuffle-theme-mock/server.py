#!/usr/bin/env python3
"""Shuffle theme style.css mock (CVE-2025-15637). Modes: vuln (1.8), patched (1.9), other (another theme in that folder)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SHUFFLE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/themes/shuffle/style.css":
            self._send(404, "Not found")
            return
        name = "Shuffle Child Demo" if MODE == "other" else "Shuffle"
        version = "1.9" if MODE == "patched" else "1.8"
        self._send(200, "/*\nTheme Name: %s\nAuthor: Edge Themes\nVersion: %s\n*/\n" % (name, version), "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
