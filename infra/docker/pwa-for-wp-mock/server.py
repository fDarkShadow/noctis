#!/usr/bin/env python3
"""PWA for WP & AMP readme mock. PWA_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PWA_MODE", "patched")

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
        if self.path == "/wp-content/plugins/pwa-for-wp/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another PWA ===\nStable tag: 1.7.72\n", "text/plain")
            v = "1.7.72" if MODE == "vuln" else "1.7.73"
            return self._send(200, "=== PWA for WP & AMP ===\nStable tag: %s\n" % v, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
