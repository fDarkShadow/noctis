#!/usr/bin/env python3
"""Snitz Forums 2000 footer mock (X-Forwarded-For SQL injection, version check).

default.asp under /forum shows the Snitz footer with the version the mock runs.

SNITZ_VERSION
  3.4.07   vulnerable release named by the advisory (the vuln image)
  3.4.06   another release (the patched image: not the named version)
SNITZ_DIR  install dir (default /forum). SNITZ_PLAIN=1 serves an unrelated page that mentions the same
           version text without the forum.snitz.com link (a catch-all that must not be reported).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("SNITZ_VERSION", "3.4.06")
BASE = os.environ.get("SNITZ_DIR", "/forum").rstrip("/")
PLAIN = os.environ.get("SNITZ_PLAIN", "0") == "1"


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
        path = self.path.split("?", 1)[0]
        if PLAIN:
            self._send(200, "<html>Snitz Forums 2000 Version %s</html>" % VERSION)
        elif path == BASE + "/default.asp":
            self._send(200, (
                "<html><head><title>Snitz Forums 2000</title></head><body>"
                '<a href="http://forum.snitz.com"><acronym title="Powered By: Snitz Forums 2000 '
                'Version %s">Snitz Forums 2000</acronym></a></body></html>' % VERSION))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
