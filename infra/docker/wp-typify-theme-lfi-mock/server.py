#!/usr/bin/env python3
"""Mock of WordPress with the Typify theme for CVE-2025-22712.
MOCK_MODE: vuln, version (flaw not reachable, only the affected version shows), patched (newer release, input refused),
catchall (answers the success marker to every request), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
STYLE = "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._route("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._route(self.rfile.read(length).decode("utf-8", "replace"))

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        post = parse_qs(form)
        if url.path == "/wp-content/themes/typify/style.css":
            if MODE == "other":
                self._send(200, STYLE % ("Typify", "Another Studio", "1.0"), "text/css")
            elif MODE == "catchall":
                self._send(200, "<html><body>Welcome. Version: 1.0</body></html>")
            else:
                self._send(200, STYLE % ("Typify", "QantumThemes", "3.0.2" if MODE == "vuln" else "3.0.3"), "text/css")
            return
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
