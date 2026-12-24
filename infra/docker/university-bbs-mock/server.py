#!/usr/bin/env python3
"""University-BBS mock for CVE-2025-63807. No fixed release exists: "patched" is another forum."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BBS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln" and self.path == "/auth/login/":
            self._send(200, '<html><head><title>\n    login\n-University-BBS</title></head>'
                            '<body><a href="/auth/forget-password">?</a></body></html>')
        elif self.path == "/auth/login/":
            self._send(200, '<html><head><title>Sign in - Campus Forum</title></head>'
                            '<body><a href="/auth/forget-password">?</a></body></html>')
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
