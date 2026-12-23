#!/usr/bin/env python3
"""PuMuKIT portal footer. Modes: vuln (5.0.11), patched (5.0.12), noendpoint (5.0.11 without /tus), other."""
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

    def do_OPTIONS(self):
        if self.path != "/tus" or MODE in ("other", "noendpoint"):
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        self.send_response(200)
        self.send_header("Tus-Resumable", "1.0.0")
        self.send_header("Tus-Version", "1.0.0")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found", "text/plain")
        if MODE == "other":
            return self._send(200, "<span class=\"version\">OtherTube 4.0.0</span>", "text/html")
        version = "5.0.12" if MODE == "patched" else "5.0.11"
        self._send(200, '<a href="https://pumukit.org">Powered by <span class="version">PuMuKIT %s</span></a>' % version, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
