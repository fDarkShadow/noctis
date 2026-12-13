#!/usr/bin/env python3
"""Femitter HTTP trailing-dot mock. FM_MODE: vuln (a path ending in a dot serves the file as application/binary),
patched (trailing dot -> 404), echo (every path with a trailing dot -> application/binary -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FM_MODE", "patched")
PAGE = b"<html><body>Femitter home</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/index.htm":
            return self._send(200, PAGE)
        if p.endswith("."):
            if MODE == "echo":
                return self._send(200, PAGE, "application/binary")
            if MODE == "vuln" and p[:-1] == "/index.htm":
                return self._send(200, PAGE, "application/binary")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
