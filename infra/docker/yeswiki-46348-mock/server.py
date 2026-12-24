#!/usr/bin/env python3
"""YesWiki backup API mock (CVE-2025-46348).

YESWIKI46348_MODE: vuln (4.5.3, list open), patched (4.5.4, 401), catchall (a product that
answers 200 JSON [] to everything).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("YESWIKI46348_MODE", "patched")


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
        url = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, "[]", "application/json")
        elif url.query == "api/archives":
            if MODE == "vuln":
                self._send(200, '[{"filename":"2025-04-12T14-34-01_archive.zip"}]', "application/json")
            else:
                self._send(401, "Not enough access rights")
        elif url.query == "PagePrincipale":
            self._send(200, '<link href="/styles/yeswiki-base.css?v=4.5.3" rel="stylesheet">')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
