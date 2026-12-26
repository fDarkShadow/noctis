#!/usr/bin/env python3
"""Mitel MiCollab version file (CVE-2024-47223). CATCHALL=1 answers every path with the same JSON."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MICOLLAB47223_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = os.environ.get("MICOLLAB_VERSION") or ("9.8.1.201" if MODE == "vuln" else "9.8.2.12")
        if self.path == "/ucs/micollab/version.json" or os.environ.get("CATCHALL"):
            self._send(200, '{"version":"%s"}' % version, "application/json")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self._send(405, "Method not allowed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
