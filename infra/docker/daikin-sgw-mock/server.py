#!/usr/bin/env python3
"""Daikin Security Gateway front page (vuln) or an unrelated gateway login page (patched mode).

The vendor ships no fixed firmware, so the clean host is another product.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DAIKIN_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        title = "Security GW" if MODE == "vuln" else "Security Gateway Login"
        if self.path == "/":
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
