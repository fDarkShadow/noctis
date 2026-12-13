#!/usr/bin/env python3
"""PHP Booking Calendar details_view.php page_info_message reflected XSS mock (CVE-2011-5045).

PHPBC_MODE:
  vuln     /details_view.php prints page_info_message raw
  patched  page_info_message is HTML-encoded
  echo     honeypot: every path prints the raw query string (plus the product marker)
PHPBC_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPBC_MODE", "patched")
DIR = os.environ.get("PHPBC_DIR", "").rstrip("/")
MARKER = "<h1>PHP Booking Calendar</h1>"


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
            self._send(200, "<html><body>%s%s</body></html>" % (unquote(parts.query), MARKER))
            return
        if parts.path == DIR + "/details_view.php" and parts.path != DIR + "/details_view.php":
            self._send(200, "<html><body>%s</body></html>" % MARKER)
        elif parts.path == DIR + "/details_view.php":
            val = parse_qs(parts.query, keep_blank_values=True).get("page_info_message", [""])[0]
            if MODE != "vuln":
                val = html.escape(val)
            self._send(200, "<html><body>%s<div class=\"msg\">%s</div></body></html>" % (MARKER, val))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
