#!/usr/bin/env python3
"""Mambo Site Server index.php mos_change_template XSS mock (CVE-2004-1825).

MAMBO1825_MODE:
  vuln     the request URI (including the query) is printed unencoded in <form action="...">
  patched  the request URI is HTML-encoded
  echo     honeypot: every path prints the request URI unencoded in a form action
MAMBO1825_DIR: install dir, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MAMBO1825_MODE", "patched")
DIR = os.environ.get("MAMBO1825_DIR", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.31"
    sys_version = ""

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
        # raw request line: http.server does not decode the URI
        uri = unquote(self.path)
        page = '<html><body><form action="%s" method="post"></form></body></html>'
        if MODE == "echo":
            self._send(200, page % uri)
        elif urlsplit(self.path).path == DIR + "/index.php":
            self._send(200, page % (uri if MODE == "vuln" else html.escape(uri)))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
