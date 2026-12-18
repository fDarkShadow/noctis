#!/usr/bin/env python3
# Mock for webgrind index.php dataFile cross-site scripting (dataFile reflected XSS).
#
# WGRD_MODE
#   vuln    : dataFile is printed unescaped.
#   patched : dataFile is HTML-escaped.
#   echo    : every path prints every query value unescaped, with the product marker (control must catch it).
# WGRD_DIR  install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WGRD_MODE", "patched")
DIR = os.environ.get("WGRD_DIR", "")
PAGE = '/index.php'
GATE = '<title>webgrind</title>'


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
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><head><title>%s</title></head><body>%s</body></html>" % (GATE, " ".join(q.values())))
        if parts.path != DIR + PAGE:
            return self._send(404, "<html><body>Not found</body></html>")
        v = q.get('dataFile', "")
        shown = v if MODE == "vuln" else html.escape(v)
        self._send(200, "<html><head><title>%s</title></head><body>value: %s</body></html>" % (GATE, shown))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
