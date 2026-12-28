#!/usr/bin/env python3
"""Magento pages with the Codazon cdz-cat-search widget (CVE-2025-60991). Modes: vuln, patched (escaped), home (only the home page is vulnerable), nowidget (no Codazon widget), echo."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CODAZON_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            # not the product: reflects the decoded request on every path
            return self._send(200, "<html><body>%s</body></html>" % unquote(self.path))
        cat = parse_qs(parts.query).get("cat", [""])[0]
        if parts.path not in ("/", "/catalogsearch/result/"):
            return self._send(404, "Not found")
        if MODE == "nowidget":
            return self._send(200, "<html><body><div data-search='%s'>Magento</div></body></html>" % cat)
        raw = MODE == "vuln" or (MODE == "home" and parts.path == "/")
        self._send(200, "<html><body><div class=\"cdz-cat-search\" data-search='%s'></div></body></html>"
                        % (cat if raw else html.escape(cat)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
