#!/usr/bin/env python3
"""MantisBT installer exposure mock (CVE-2017-12419).

MANTIS_MODE: vuln (admin/install.php reachable) | patched (admin/ removed, 404) |
blanket (honeypot: every path answers with the installer text)
MANTIS_BASE: install folder, default empty (web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MANTIS_MODE", "patched")
BASE = os.environ.get("MANTIS_BASE", "").rstrip("/")
PAGE = "<html><body><h1>MantisBT Administration - Installation</h1><p>Installing Database</p><p>Could not connect to database.</p></body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, PAGE)
        elif MODE == "vuln" and path == BASE + "/admin/install.php":
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
