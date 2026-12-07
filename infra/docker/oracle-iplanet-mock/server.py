#!/usr/bin/env python3
"""Oracle iPlanet Web Server 7.0 administration console mock (CVE-2012-0516).

Vuln mode echoes the productNameSrc parameter of /admingui/version/Masthead.jsp
unescaped inside a script block; patched mode HTML-escapes it. Any other path
answers 404 (so the feed's control request must not reflect).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("IPLANET_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/admingui/version/Masthead.jsp":
            val = parse_qs(parts.query, keep_blank_values=True).get("productNameSrc", [""])[0]
            if not VULN_MODE:
                val = html.escape(val)
            self._send(200, "<html><head><style>.m{background:url('" + val +
                       "')}</style></head><body><div class=\"m\">Oracle iPlanet Web Server 7.0</div></body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
