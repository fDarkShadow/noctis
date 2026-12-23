#!/usr/bin/env python3
"""WordPress mock for the Authorizer (CVE-2026-81294) and Ninja Forms Layout & Styles
(CVE-2026-81772) version tests.

WP446_MODE: vuln (Authorizer 3.15.1, add-on 3.0.31), patched (3.15.2, 3.0.32),
other (a different product answering 200 to everything).
WP446_FORM=contact: the form, and the add-on assets, are only on /contact/.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WP446_MODE", "patched")
AUTHORIZER = "3.15.1" if MODE == "vuln" else "3.15.2"
STYLE = "3.0.31" if MODE == "vuln" else "3.0.32"
FORM = ("<script src=\"/wp-content/plugins/ninja-forms-style/layouts/assets/js/min/front-end.js"
        f"?ver={STYLE}\" id=\"nf-layout-front-end-js\"></script>")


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
        path = urlsplit(self.path).path
        only_contact = os.environ.get("WP446_FORM") == "contact"
        if MODE == "other":
            self._send(200, "<html><title>Media Portal</title><body>Welcome</body></html>")
        elif path == "/wp-content/plugins/authorizer/readme.txt":
            self._send(200, f"=== Authorizer ===\nContributors: figureone\nStable tag: {AUTHORIZER}\n\n"
                       "== Description ==\n", "text/plain")
        elif path in ("/", "/contact/"):
            form = FORM if path == "/contact/" or not only_contact else ""
            self._send(200, f"<!DOCTYPE html><html><head><title>Site</title></head><body>{form}</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
