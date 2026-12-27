#!/usr/bin/env python3
"""Mock of the wpb-show-core subscribe.php reflection (CVE-2024-1956).

WPB_MODE: vuln (countries echoed raw), subdir (same under /blog), patched (escaped),
catchall (every path echoes the field), textplain (raw echo served as text/plain).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPB_MODE", "patched")
PATH = "/wp-content/plugins/wpb-show-core/auto-suggest-categories/subscribe.php"
if MODE == "subdir":
    PATH = "/blog" + PATH


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != PATH and MODE != "catchall":
            return self._send(404, "Not found")
        value = form.get("countries", [""])[0]
        if MODE == "patched":
            value = html.escape(value, quote=True)
        ct = "text/plain" if MODE == "textplain" else "text/html; charset=UTF-8"
        self._send(200, f'<input type="hidden" name="countries" value="{value}">', ct)

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
