#!/usr/bin/env python3
"""Kiwix Server search pattern XSS mock (CVE-2015-1032).

KIWIX_MODE: vuln (pattern printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("KIWIX_MODE", "patched")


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
        if MODE == "echo":
            self._send(200, "<html><body><p>Welcome to Kiwix Server</p><p>%s</p></body></html>" % parts.query)
            return
        if parts.path == "/":
            self._send(200, "<html><body><h1>Welcome to Kiwix Server</h1></body></html>")
        elif parts.path == "/search":
            pat = ""
            for kv in parts.query.split("&"):
                if kv.startswith("pattern="):
                    pat = unquote(kv[8:])
            if MODE != "vuln":
                pat = html.escape(pat)
            self._send(200, "<html><body><p>Fulltext search unavailable</p><p>%s</p></body></html>" % pat)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
