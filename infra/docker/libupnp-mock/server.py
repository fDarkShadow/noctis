#!/usr/bin/env python3
# Mock for CVE-2016-6255 — libupnp < 1.6.21 unauthenticated POST file write.
#
# LIBUPNP_MODE
#   vuln    : POST stores the body under the requested path (200), GET serves it back.
#   patched : POST is refused (501); GET of any path answers 404.
#   blanket : every GET answers 200 with the last POSTed body (control must keep it
#             from being reported); not used in the inventory.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LIBUPNP_MODE", "patched")
STORE = {}
LAST = [b""]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        if MODE == "patched":
            self._send(501, "Not Implemented")
            return
        STORE[self.path] = body
        LAST[0] = body
        self._send(200, "")

    def do_GET(self):
        if MODE == "blanket" and LAST[0]:
            self._send(200, LAST[0])
        elif MODE == "vuln" and self.path in STORE:
            self._send(200, STORE[self.path])
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
