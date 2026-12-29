#!/usr/bin/env python3
"""Quick.CMS public pages (CVE-2025-54175/54540/55175). Modes: vuln, patched, ext, ext_patched, other."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("QUICKCMS_MODE", "patched")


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
        if self.path not in ("/", "/admin.php"):
            self._send(404, "Not found")
            return
        product = {"vuln": "Quick.Cms v6.8", "ext": "Quick.Cms.Ext v6.8", "patched": "Quick.Cms v6.7",
                   "ext_patched": "Quick.Cms.Ext v6.7"}.get(MODE)
        if product:
            self._send(200, f'<html><head><meta name="generator" content="{product}" /></head><body></body></html>')
        else:
            self._send(200, "<html><body>Advisory: Quick.Cms v6.8 and Quick.Cms.Ext v6.8 reflected XSS.</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
