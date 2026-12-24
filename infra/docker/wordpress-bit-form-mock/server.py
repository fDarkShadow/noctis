#!/usr/bin/env python3
"""Bit Form readme mock for CVE-2025-6679. BF_MODE: vuln (2.20.3), patched (2.20.4), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("BF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/bit-form/readme.txt":
            name = "Contact Form builder by Other Forms" if MODE == "other" else "Contact Form builder by Bit Form: Multi Step Form"
            version = "2.20.4" if MODE == "patched" else "2.20.3"
            return self._send(200, "=== %s ===\nContributors: bitpressadmin\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
