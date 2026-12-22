#!/usr/bin/env python3
"""User Registration Advanced Fields readme: vuln 1.6.20, patched 1.6.21, other is another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("URAF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/plugins/user-registration-advanced-fields/readme.txt":
            return self._send(404, "Not found")
        name = "Profile Builder" if MODE == "other" else "User Registration Advanced Fields"
        version = "1.6.21" if MODE == "patched" else "1.6.20"
        return self._send(200, "=== %s ===\nContributors: wpeverest\nStable tag: %s\n\n== Changelog ==\n\n"
                               "= %s - 01/01/2026 =\n* Fix\n" % (name, version, version), "text/plain")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
