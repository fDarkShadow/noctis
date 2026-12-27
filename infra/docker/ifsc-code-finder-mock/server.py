#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from html import escape
from mocklib import serve

MODE = os.environ.get("IFSC_MODE", "patched")
# Public pages of IFSC Code Finder. vuln echoes the searched text, patched encodes it; neither mode marks a release
# (1.0 is the only one), so presence is reported on both by the profile test. echo: a reflecting site that is not the product.
TITLE = "Bank lookup" if MODE == "echo" else "IFSC Code Finder Portal | Home Page"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def page(self, extra=""):
        self._send(200, '<!DOCTYPE html><html><head><title>%s</title></head><body><form method="post" action="search.php">'
                        '<input name="searchifsccode" type="text"></form>%s</body></html>' % (TITLE, extra))

    def do_GET(self):
        if self.path in ("/ifscfinder/index.php", "/ifscfinder/"):
            self.page()
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path != "/ifscfinder/search.php":
            return self._send(404, "Not found")
        value = parse_qs(data).get("searchifsccode", [""])[0]
        if MODE == "patched":
            value = escape(value)
        self.page('<h4>Result against "%s" keyword</h4>' % value)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
