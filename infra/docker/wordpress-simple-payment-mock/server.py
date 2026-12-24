#!/usr/bin/env python3
"""Simple Payment readme mock for CVE-2026-81767 and CVE-2025-6688. SP_MODE: vuln (2.5.2), patched (2.5.3), other
(another plugin). SP_VERSION overrides the announced version."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SP_MODE", "patched")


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
        if self.path == "/wp-content/plugins/simple-payment/readme.txt":
            name = "Easy Simple Payment Button" if MODE == "other" else "Simple Payment"
            version = "2.5.3" if MODE == "patched" else "2.5.2"
            version = os.environ.get("SP_VERSION", version)
            return self._send(200, "=== %s ===\nContributors: idokd\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
