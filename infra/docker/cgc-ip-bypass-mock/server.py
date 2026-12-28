#!/usr/bin/env python3
"""Mock of a WordPress site behind CGC Maintenance Mode (CVE-2024-30480).

CGC_MODE: vuln (127.0.0.1 in Client-IP, else X-Forwarded-For, lets the visitor in), behind-proxy (same, but a reverse
proxy appends its client to X-Forwarded-For), patched (the header is ignored), any-header (any
forwarded address lets the visitor in: a redirect unrelated to the plugin's flaw, must stay silent).
CGC_VERSION is the stable tag of the readme.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CGC_MODE", "patched")
VERSION = os.environ.get("CGC_VERSION", "1.2.1")
README = f"=== CGC Maintenance Mode ===\nAuthor: noctis\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        xff = self.headers.get("X-Forwarded-For")
        if xff and MODE == "behind-proxy":
            xff += ", 10.0.0.1"
        forwarded = self.headers.get("Client-IP") or xff
        if self.path == "/wp-content/plugins/cgc-maintenance-mode/readme.txt":
            self._send(200, README)
        elif self.path != "/":
            self._send(404, "Not found")
        elif (MODE in ("vuln", "behind-proxy") and forwarded == "127.0.0.1") or (MODE == "any-header" and forwarded):
            self._send(200, "<html><body>Home page</body></html>")
        else:
            self._send(302, headers={"Location": "/maintenance/"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
