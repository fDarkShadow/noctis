#!/usr/bin/env python3
"""DLGuard cart searchCart parameter XSS mock (CVE-2011-5115).

DLGUARD_MODE:
  vuln     <dir>/index.php prints the searchCart parameter unencoded, with the DLGuard footer
  patched  searchCart is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no DLGuard footer)
DLGUARD_DIR: cart folder, default "/dlguard/cart"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DLGUARD_MODE", "patched")
DIR = os.environ.get("DLGUARD_DIR", "/dlguard/cart")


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
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        search = params.get("searchCart", "")
        if MODE != "vuln":
            search = html.escape(search)
        self._send(200, '<html><body><input name="searchCart" value="%s">'
                        "<p>Powered by DLGuard</p></body></html>" % search)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
