#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import unquote, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MOINMOIN_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        page = unquote(urlsplit(self.path).path.lstrip("/")) or "FrontPage"
        shown = page if VULN_MODE else escape(page)
        self._send(200, "<html><head><title>%s - MoinMoin</title>"
                        '<link rel="alternate" type="application/rss+xml" '
                        'href="/%s?action=rss_rc"></head>'
                        "<body><p>Powered by MoinMoin</p></body></html>"
                   % (escape(page), shown))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
