#!/usr/bin/env python3
"""Quick.CMS public pages (CVE-2024-58308). Modes: vuln, patched, other."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("QUICKCMS_MODE", "patched")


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
        if self.path not in ("/", "/admin.php"):
            self._send(404, "Not found")
            return
        version = {"vuln": "6.7", "patched": "6.8"}.get(MODE)
        if version:
            self._send(200, f'<html><body><footer><a href="https://opensolution.org/">CMS by Quick.Cms v{version}</a></footer></body></html>')
        else:
            self._send(200, "<html><body>Advisory: Quick.Cms v6.7 login SQL injection, upgrade now.</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
