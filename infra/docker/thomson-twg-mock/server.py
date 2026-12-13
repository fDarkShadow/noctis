#!/usr/bin/env python3
"""Thomson TWG850-4 wireless VoIP cable modem web interface mock.

THOMSON_MODE: vuln (GatewaySettings.bin downloadable without a login) |
patched (GatewaySettings.bin refused) | blanket (honeypot: every path serves the same
settings blob) | other (not a Thomson device)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("THOMSON_MODE", "patched")
HOME = "<html><head><title>Thomson Gateway</title></head><body>Thomson TWG850-4</body></html>"
BLOB = b"\x00\x01\x02Broadcom\x00ThomsonAP\x00passphrase\x00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(200, "<html><title>Other</title></html>")
        elif MODE == "blanket":
            self._send(200, HOME.encode() + BLOB, "application/octet-stream")
        elif path == "/":
            self._send(200, HOME)
        elif path == "/GatewaySettings.bin" and MODE == "vuln":
            self._send(200, BLOB, "application/octet-stream")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
