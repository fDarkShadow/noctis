#!/usr/bin/env python3
"""OTP-less one tap Sign in: readme.txt and the anonymous logout branch of otpless_authorize_user.
OTPLESS_MODE: vuln, patched (no longer affected). OTPLESS_UNCONFIGURED=1: the plugin never registers its handler."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("OTPLESS_MODE", "patched") == "vuln"
UNCONFIGURED = os.environ.get("OTPLESS_UNCONFIGURED", "") == "1"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/otpless/readme.txt":
            v = "2.0.59" if VULN else "2.0.60"
            return self._send(200, "=== OTP-less one tap Sign in ===\nStable tag: %s\n" % v, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        referer = self.headers.get("Referer")
        if data.startswith("logout=") and referer and not UNCONFIGURED:
            return self._send(302, "", headers=[("Location", referer)])
        self._send(200, "<html><title>Blog</title></html>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
