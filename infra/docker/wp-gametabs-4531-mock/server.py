#!/usr/bin/env python3
"""Game-Tabs main_page.php n XSS mock (CVE-2014-4531).

GAMETABS_MODE: vuln (n printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
GAMETABS_BASE: WordPress base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GAMETABS_MODE", "patched")
BASE = os.environ.get("GAMETABS_BASE", "").rstrip("/")
SCRIPT = BASE + "/wp-content/plugins/game-tabs/main_page.php"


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s<p>Powered by WordPress</p></body></html>" % " ".join(params.values()))
            return
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = params.get("n", "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, "<html><body>%s<p>Powered by WordPress</p></body></html>" % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
