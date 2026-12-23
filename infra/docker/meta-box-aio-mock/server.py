#!/usr/bin/env python3
"""Meta Box AIO readme (CVE-2026-14488): vuln 3.8.0, patched 3.9.0, other plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("METABOX_MODE", "patched")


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
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/meta-box-aio/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Meta Box AIO"
            ver = "3.9.0" if MODE == "patched" else "3.8.0"
            self._send(200, "=== %s ===\nContributors: rilwis\nStable tag: %s\n" % (name, ver), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
