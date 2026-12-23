#!/usr/bin/env python3
"""WordPress + Theme My Login mock: plugin readme only."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("TML_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
JSON = "application/json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/wp-content/plugins/theme-my-login/readme.txt":
            title = "Another Plugin" if VARIANT == "other" else "Theme My Login"
            version = "7.2.1" if VULN else "7.2.2"
            return self._send(200, f"=== {title} ===\nStable tag: trunk\n\n== Changelog ==\n\n= {version} =\n* Release\n", "text/plain")
        self._send(404, "Not found")

    do_GET = do_POST = do_PUT = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
