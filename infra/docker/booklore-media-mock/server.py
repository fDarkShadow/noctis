#!/usr/bin/env python3
"""BookLore mock for CVE-2025-62614: media endpoints without a token."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("BOOKLORE_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(204)
        elif self.path == "/api/v1/public-settings":
            self._send(200, '{"oidcEnabled":false,"oidcProviderDetails":null}')
        elif self.path.startswith("/api/v1/media/") and VULN:
            self._send(204)
        else:
            self._send(403)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
