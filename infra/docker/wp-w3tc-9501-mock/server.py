#!/usr/bin/env python3
"""W3 Total Cache (CVE-2025-9501): vuln readme 2.8.12, patched 2.8.13, other plugin readme, subdir (/blog)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("W3TC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        base = "/blog" if MODE == "subdir" else ""
        if path == base + "/wp-content/plugins/w3-total-cache/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "W3 Total Cache"
            ver = "2.8.13" if MODE == "patched" else "2.8.12"
            self._send(200, "=== %s ===\nContributors: boldgrid\nStable tag: %s\n" % (name, ver), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
