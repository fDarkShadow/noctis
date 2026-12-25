#!/usr/bin/env python3
"""SpinetiX Fusion backup directory. Modes: vuln, patched, other (a listing on another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SPINETIX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/content/files/backups/" and MODE in ("vuln", "other"):
            headers = [("X-spinetix-serial", "000000"), ("X-spinetix-hw", "BonsaiT")] if MODE == "vuln" else []
            index = "<html><head><title>Index of /content/files/backups</title></head><body><h1>Index of /content/files/backups</h1></body></html>"
            return self._send(200, index, headers=headers)
        if path == "/content/files/backups/":
            return self._send(403, "Forbidden", headers=[("X-spinetix-serial", "000000")])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
