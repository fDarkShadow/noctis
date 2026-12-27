#!/usr/bin/env python3
"""Zyxel ZLD login page (CVE-2024-42057, CVE-2024-42061).

ZLD_MODE: vuln / patched (5.39 build) / hseries (uOS model) / other (no Zyxel title).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZLD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=(), head=False):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def do_GET(self):
        title = {"hseries": "USG FLEX 100H", "other": "Login"}.get(MODE, "USG FLEX 100")
        build = "240822021433" if MODE == "patched" else "220315042158"
        self._send(200, '<!DOCTYPE html>\n<html class="x-strict"><head>\n<meta charset="utf-8">\n'
                        '<title>%s</title>\n<link rel="shortcut icon" href="/images/favicon.ico?v=%s" '
                        'type="image/x-icon">\n</head><body></body></html>\n' % (title, build))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
