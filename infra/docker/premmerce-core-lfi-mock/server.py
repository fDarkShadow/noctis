#!/usr/bin/env python3
"""Premmerce mock. PM_MODE: vuln (1.3.19), patched (1.3.20), other (another plugin), catchall (the readme of
another plugin and the same page for every other request). PM_MODE_VERSION overrides the announced version."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("PM_MODE", "patched")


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
        if self.path == "/wp-content/plugins/premmerce/readme.txt":
            name = "Another Plugin" if MODE in ("other", "catchall") else "Premmerce"
            version = os.environ.get("PM_MODE_VERSION", "1.3.19" if MODE != "patched" else "1.3.20")
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
