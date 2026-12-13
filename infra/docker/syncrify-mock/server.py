#!/usr/bin/env python3
"""Syncrify login page mock. SYNC_MODE: vuln | patched. SYNC_VERSION / SYNC_BUILD override the printed
version (default 2.1 / 415 in vuln, 2.1 / 420 in patched). SYNC_OTHER=1: another product (no Syncrify strings)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SYNC_MODE", "patched")
VER = os.environ.get("SYNC_VERSION", "2.1")
BUILD = os.environ.get("SYNC_BUILD", "415" if MODE == "vuln" else "420")
OTHER = os.environ.get("SYNC_OTHER", "") == "1"
PAGE = ("<html><head><title>Syncrify - Fast incremental backup - Version: %s - build %s</title></head>"
        "<body><h3>Syncrify %s - build %s</h3><p>Synametrics Technologies</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/app"):
            if OTHER:
                return self._send(200, "<html><title>Backup Console</title><p>Version: %s - build %s</p></html>" % (VER, BUILD))
            return self._send(200, PAGE % (VER, BUILD, VER, BUILD))
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
