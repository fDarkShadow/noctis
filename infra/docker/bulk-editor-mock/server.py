#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("BULK_EDITOR_MODE", "patched") == "vuln"
PREFIX = os.environ.get("BULK_EDITOR_PREFIX", "")
OTHER = os.environ.get("BULK_EDITOR_VARIANT", "") == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/bulk-editor/readme.txt":
            name = "Simple Bulk Actions" if OTHER else "WOLF - WordPress Posts Bulk Editor and Manager Professional"
            ver = "1.0.9" if VULN else "1.1.0"
            return self._send(200, f"=== {name} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* security fix\n")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
