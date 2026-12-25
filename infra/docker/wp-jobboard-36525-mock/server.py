#!/usr/bin/env python3
"""WPJobBoard readme (CVE-2023-36525).

MOCK_MODE: other (another plugin's readme under the same path), noreadme
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPJOBBOARD_MODE", "patched")
ALT = os.environ.get("MOCK_MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def readme(self, name, version):
        return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (name, version), "text/plain")

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/wpjobboard/readme.txt" and ALT != "noreadme":
            if ALT == "other":
                return self.readme("WP Job Board Lite", "1.0.0")
            return self.readme("WPJobBoard", "5.9.0" if MODE == "vuln" else "5.10.1")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
