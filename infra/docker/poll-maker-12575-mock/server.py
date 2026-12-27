#!/usr/bin/env python3
# Mock for CVE-2024-12575 (modes: vuln, patched, other).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("POLLMAKER_MODE", "patched")


README = "=== Poll Maker by AYS - Versus Polls, Anonymous Polls, Image Polls ===\nStable tag: %s\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE != "other" and path == "/wp-content/plugins/poll-maker/README.txt":
            return self._send(200, README % ("5.8.9" if MODE == "vuln" else "5.9.0"), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
