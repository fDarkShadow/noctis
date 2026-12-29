#!/usr/bin/env python3
"""Chamilo home page and changelog (CVE-2025-52475).

CHAMILO_MODE: vuln (1.11.28) | patched (1.11.30).
MOCK_MODE: (empty) | footer (no changelog, version in the footer link) | other (catch-all site that is not Chamilo)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VERSION = "1.11.28" if os.environ.get("CHAMILO_MODE", "patched") == "vuln" else "1.11.30"
MODE = os.environ.get("MOCK_MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(200, f"<html><body><h1>Library {VERSION}</h1></body></html>")
        elif path == "/index.php":
            link = f'<a href="#">Chamilo {VERSION}</a>' if MODE == "footer" else "Chamilo"
            self._send(200, f"<html><head><title>Chamilo</title></head><body><footer>Powered by {link}</footer></body></html>")
        elif path == "/documentation/changelog.html" and MODE == "":
            self._send(200, f"<html><body><h1>Chamilo {VERSION} - Test, 1st of May, 2025</h1></body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
