#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SANTAFOX_MODE", "patched") == "vuln"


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
        p = self.path
        path = urlsplit(p).path
        if path in ("/", "/index.php"):
            self._send(200, "<html><head><title>Santafox</title></head>"
                            "<body><h1>Santafox CMS</h1></body></html>")
        elif path == "/search.html":
            q = parse_qs(urlsplit(p).query).get("search", [""])[0]
            shown = q if VULN_MODE else escape(q)
            self._send(200, '<html><body><form action="search.html">'
                            '<input type="text" name="search" value="%s"></form>'
                            '<p>Santafox search</p></body></html>' % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
