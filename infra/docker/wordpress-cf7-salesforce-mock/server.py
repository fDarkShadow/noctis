#!/usr/bin/env python3
"""WordPress cf7-salesforce mock: vuln, patched (fixed release) or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CF7SF_MODE", "patched")
DIR = os.environ.get("CF7SF_DIR", "")
FILE = "/wp-content/plugins/cf7-salesforce/readme.txt"
VERSION = "1.4.4" if MODE == "patched" else "1.4.3"
README = "=== Integration for Salesforce and Contact Form 7, WPForms, Elementor, Formidable, Ninja Forms ===\nContributors: mock\nRequires at least: 5.0\nStable tag: " + VERSION + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE != "other" and path == DIR + FILE:
            self._send(200, README)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
