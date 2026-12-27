#!/usr/bin/env python3
"""Stockholm theme release (CVE-2024-34551).

STOCKHOLM_MODE: vuln (9.6) or patched (9.7). STOCKHOLM_THEME / STOCKHOLM_NAME override the release and theme name.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("STOCKHOLM_MODE", "patched") == "vuln"
THEME = os.environ.get("STOCKHOLM_THEME", "9.6" if VULN else "9.7")
NAME = os.environ.get("STOCKHOLM_NAME", "Stockholm")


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
        if urlsplit(self.path).path == "/wp-content/themes/stockholm/style.css":
            return self._send(200, f"/*\nTheme Name: {NAME}\nVersion: {THEME}\n*/\n", "text/css")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
