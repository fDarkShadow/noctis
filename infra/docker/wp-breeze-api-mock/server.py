#!/usr/bin/env python3
"""WordPress Breeze Cache readme mock (CVE-2025-13864). MOCK_VARIANT=other: another plugin."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VERSION = "2.2.21" if VULN else "2.2.22"
NAME = "Breeze Forms" if VARIANT == "other" else "Breeze - WordPress Cache Plugin"
README = "=== %s ===\nContributors: cloudways\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update\n" % (NAME, VERSION, VERSION)
if VARIANT == "other":
    README = README.replace("cloudways", "someone").replace("=== Breeze", "=== Breezy")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not Found")
        path = url.path[len(PREFIX):]
        route = query.get("rest_route", [""])[0]
        if path == "/wp-content/plugins/breeze/readme.txt":
            return self._send(200, README, "text/plain")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
