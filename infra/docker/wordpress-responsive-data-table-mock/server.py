#!/usr/bin/env python3
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
AJAX = os.environ.get("MOCK_AJAX", "on")
PREFIX = os.environ.get("MOCK_PREFIX", "")
README = '=== Responsive Data Table ===\nContributors: x\nStable tag: 1.0.0\n\n== Description ==\nText.\n\n== Changelog ==\n= 1.3 =\n* change\n\n= 1.2 =\n* change\n\n= 1.0 =\n* change\n\n' if VULN else '=== Responsive Data Table ===\nContributors: x\nStable tag: 1.4\n\n== Description ==\nText.\n\n== Changelog ==\n= 1.4 =\n* change\n\n= 1.3 =\n* change\n\n= 1.2 =\n* change\n\n= 1.0 =\n* change\n\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        self.path = self.path[len(PREFIX):]
        if self.path == "/wp-content/plugins/responsive-data-table/readme.txt":
            return self._send(200, README)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
