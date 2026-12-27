#!/usr/bin/env python3
"""Listivo theme (CVE-2024-13867). LISTIVO_MODE vuln|patched; LISTIVO_ESCAPED=1: old theme whose search escapes
(version test only); LISTIVO_OTHER=1: another theme that echoes s unescaped."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LISTIVO_MODE", "patched") == "vuln"
ESCAPED = not VULN or os.environ.get("LISTIVO_ESCAPED") == "1"
OTHER = os.environ.get("LISTIVO_OTHER") == "1"
THEME = "/wp-content/themes/%s/" % ("astra" if OTHER else "listivo")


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

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == THEME + "style.css" and not OTHER:
            self._send(200, "/*\nTheme Name: Listivo\nVersion: %s\n*/\n" % ("2.3.67" if VULN else "2.3.68"), "text/css")
        elif url.path == "/":
            s = parse_qs(url.query).get("s", [""])[0]
            if ESCAPED and not OTHER:
                s = html.escape(s)
            self._send(200, '<html><head><link rel="stylesheet" href="%sstyle.css"></head><body><h1>Results for %s</h1>'
                       '</body></html>' % (THEME, s))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
