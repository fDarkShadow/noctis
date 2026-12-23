#!/usr/bin/env python3
"""WordPress + FundEngine mock: plugin readme only."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("FUNDENGINE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
HTML = "text/html; charset=UTF-8"
JSON = "application/json; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=HTML, extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT != "other" and self.path == "/wp-content/plugins/wp-fundraising-donation/readme.txt":
            version = "1.7.9" if VULN else "1.8.1"
            return self._send(200, f"=== FundEngine – Donation and Crowdfunding Platform ===\n\nStable tag: {version}\n", "text/plain")
        if VARIANT == "other" and self.path.endswith("/readme.txt"):
            return self._send(200, "=== Another Plugin ===\n\nStable tag: 1.7.9\n", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
