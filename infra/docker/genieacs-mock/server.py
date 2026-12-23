#!/usr/bin/env python3
"""GenieACS northbound interface (CVE-2025-56015): the preset list."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("GENIEACS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GENIEACS_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "catchall":
            self._send(200, "[\n\n]")
        elif not VULN:
            self._send(401, "Unauthorized", "text/plain", [("WWW-Authenticate", 'Basic realm="nbi"')])
        else:
            version = {"later": "1.2.16+250101abcdef", "older": "1.2.9+210101abcdef"}.get(VARIANT, "1.2.13+240606fc80")
            headers = [("GenieACS-Version", version)]
            if self.path.startswith("/presets/"):
                self._send(200, "[\n\n]", "application/json", headers + [("total", "0")])
            else:
                self._send(404, "404 Not Found", "text/plain", headers)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
