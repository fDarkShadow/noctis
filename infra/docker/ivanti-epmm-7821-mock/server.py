#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EPMM_7821_MODE", "patched")

# EPMM_7821_VERSION overrides the advertised release (range boundary hosts).
VERSION = os.environ.get("EPMM_7821_VERSION") or ("12.8.0.0" if MODE == "vuln" else "12.8.0.1")
# EPMM_7821_PRODUCT=other serves the same style sheet without any product name.
BRAND = "Portal" if os.environ.get("EPMM_7821_PRODUCT") == "other" else "Ivanti User Portal"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/mifs/user/login.jsp"):
            self._send(200, f'<html><head><title>{BRAND}: Sign In</title>'
                            f'<link rel="stylesheet" href="/mifs/css/ui.login.css?{VERSION}">'
                            '</head><body>Sign In</body></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self): self._send(405, "Method not allowed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
