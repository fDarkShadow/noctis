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
README = '=== WP Visual Adverts ===\nContributors: x\nStable tag: 2.3.0\n\n== Description ==\nText.\n\n== Changelog ==\n= 2.3.0 =\n* change\n\n= 2.2.2 =\n* change\n\n= 2.2.1 =\n* change\n\n' if VULN else '=== WP Visual Adverts ===\nContributors: x\nStable tag: 2.4.0\n\n== Description ==\nText.\n\n== Changelog ==\n= 2.4.0 =\n* change\n\n= 2.3.0 =\n* change\n\n= 2.2.2 =\n* change\n\n= 2.2.1 =\n* change\n\n'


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
        if self.path == "/wp-content/plugins/wp-visual-adverts/readme.txt":
            return self._send(200, README)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
