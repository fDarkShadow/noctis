#!/usr/bin/env python3
"""MyBB search keywords XSS mock (CVE-2014-1840).

MYBB_MODE:
  vuln     POST <dir>/search.php prints the keywords raw
  patched  the keywords are HTML-encoded
  echo     catch-all: every POST (any path) prints the keywords raw; the board index is served at <dir>/index.php
MYBB_DIR: install folder, default "" (web root); other paths answer 404 (echo answers POST everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MYBB_MODE", "patched")
DIR = os.environ.get("MYBB_DIR", "").rstrip("/")
NOT_FOUND = "<html><body><h1>Not Found</h1></body></html>"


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
        if self.path.split("?")[0] == DIR + "/index.php":
            self._send(200, "<html><head><title>Forum</title></head><body>Powered By MyBB</body></html>")
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if MODE != "echo" and self.path.split("?")[0] != DIR + "/search.php":
            self._send(404, NOT_FOUND)
            return
        kw = form.get("keywords", [""])[0]
        if MODE == "patched":
            kw = html.escape(kw)
        self._send(200, '<html><body><form action="search.php"><input name="keywords" value="" />'
                   "<p>Search results for: %s</p></form></body></html>" % kw)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
