#!/usr/bin/env python3
"""Synology Photo Station m/login.php reflected XSS mock (CVE-2015-4656).

PHOTO4656_MODE:
  vuln     m/login.php prints the success parameter raw
  patched  the value is HTML-encoded
  echo     honeypot without the Photo Station page: every path prints its decoded query string raw
PHOTO4656_DIR: install folder, default "/photo"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PHOTO4656_MODE", "patched")
DIR = os.environ.get("PHOTO4656_DIR", "/photo")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == DIR + "/m/login.php":
            v = parse_qs(parts.query).get("success", [""])[0]
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<html><head><title>Synology</title></head><body><h1>Photo Station</h1>"
                            "<p>Synology Inc.</p><div class=\"msg\">%s</div></body></html>" % v)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
