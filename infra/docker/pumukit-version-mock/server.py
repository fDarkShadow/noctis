#!/usr/bin/env python3
"""PuMuKIT portal footer. Modes: vuln (5.0.7), patched (5.0.8), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PUMUKIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found", "text/plain")
        if MODE == "other":
            return self._send(200, "<span class=\"version\">OtherTube 4.0.0</span>", "text/html")
        version = "5.0.8" if MODE == "patched" else "5.0.7"
        self._send(200, '<a href="https://pumukit.org">Powered by <span class="version">PuMuKIT %s</span></a>' % version, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
