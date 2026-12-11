#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ADMINSYSTEMS_MODE", "patched") == "vuln"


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
        u = urlsplit(self.path)
        if u.path in ("/", "/index.php"):
            page = parse_qs(u.query, keep_blank_values=True).get("page", ["home"])[0]
            shown = page if VULN_MODE else escape(page)
            self._send(200, '<html><head><title>Site</title></head><body>'
                            '<div class="content"><form action="index.php?page=%s&amp;lang=">'
                            '</form></div>'
                            '<div class="footer">Powered by <a href="http://adminsystems.example/">Adminsystems</a></div>'
                            '</body></html>' % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
