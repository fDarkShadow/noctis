#!/usr/bin/env python3
"""Hestia Nginx Cache readme mock. HESTIA_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HESTIA_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/hestia-nginx-cache/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Cache ===\nStable tag: 2.4.0\n", "text/plain")
            v = "2.4.0" if MODE == "vuln" else "2.4.1"
            return self._send(200, "=== Hestia Nginx Cache ===\nStable tag: %s\n" % v, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
