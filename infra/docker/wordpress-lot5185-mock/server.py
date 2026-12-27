#!/usr/bin/env python3
"""WordPress readme mock for Pray For Me and Flaming Forms.

MOCK_PRODUCT: pray-for-me | flaming-forms. MOCK_MODE: vuln, patched (plugin removed), other (another plugin's readme at
the same path), catchall (one unrelated page for every request). MOCK_PREFIX: WordPress subdirectory."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "pray-for-me")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

DESCRIPTION = {
    "pray-for-me": "Collect and track prayer request effortlessly.",
    "flaming-forms": "This plugin was created to help with user manage forms, form submission, and email notifications.",
}
HEAD = "=== Plugin Name ===\nContributors: jcaruso001, cbutcher84\nStable tag: trunk\n\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if urlsplit(self.path).path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/readme.txt":
            if MODE == "vuln":
                return self._send(200, HEAD + DESCRIPTION[PRODUCT] + "\n")
            if MODE == "other":
                return self._send(200, "=== Plugin Name ===\nContributors: someone\nStable tag: 2.0\n\nA gallery.\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
