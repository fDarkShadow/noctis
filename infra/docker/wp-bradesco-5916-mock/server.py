#!/usr/bin/env python3
"""WP e-Commerce Bradesco Gateway falha.php query string XSS mock (CVE-2013-5916).

BRADESCO_MODE: vuln (query string printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
BRADESCO_BASE: WordPress base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BRADESCO_MODE", "patched")
BASE = os.environ.get("BRADESCO_BASE", "").rstrip("/")
SCRIPT = BASE + "/wp-content/plugins/wp-e-commerce/wpsc-merchants/bradesco-gateway/falha.php"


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
        qs = parts.query
        if MODE == "echo":
            self._send(200, '<html><body><p>Falha: %s</p></body></html>' % qs)
            return
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = qs
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, '<html><body><p>Falha: %s</p></body></html>' % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
