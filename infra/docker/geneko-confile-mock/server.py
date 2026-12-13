#!/usr/bin/env python3
"""Geneko confFile.bkg mock. GK_MODE: vuln (backup served), patched (404), echo (same text for any .bkg path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("GK_MODE", "patched")
CONF = b"[system]\nhostname=router\n[admin_admin]\nadmin_admin.password=NOCTIS_MOCK_PASSWORD\nadmin_admin.level=1\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo" and p.startswith("/configuration/") and p.endswith(".bkg"):
            return self._send(200, CONF)
        if MODE == "vuln" and p == "/configuration/confFile.bkg":
            return self._send(200, CONF)
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
