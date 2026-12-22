#!/usr/bin/env python3
"""Datalogics mock: DL_MODE vuln (2.6.62, not connected) / token (2.6.62, token set) / patched (2.6.63)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DL_MODE", "patched")
PREFIX = os.environ.get("DL_MODE_PREFIX", "")
README = "=== Datalogics Ecommerce Delivery - Datalogics ===\nContributors: noctis\nStable tag: {}\n\nShipping.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/datalogics/README.txt":
            return self._send(200, README.format("2.6.63" if MODE == "patched" else "2.6.62"), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if self.path != PREFIX + "/?rest_route=/datalogics-0/v1/update-settings/":
            return self._send(404, "Not found")
        if MODE == "token" or form.get("token", [None])[0] != "":
            return self._send(403, '{"code":"invalid_token","message":"Invalid token"}', "application/json")
        self._send(400, '{"code":"invalid_settings","message":"Settings parameter is empty"}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
