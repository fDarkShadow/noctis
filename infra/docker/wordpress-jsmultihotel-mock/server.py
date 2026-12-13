#!/usr/bin/env python3
"""WordPress JS Multi Hotel delete_img.php path reflected XSS mock.

JSMH_MODE:
  vuln     delete_img.php prints the path parameter raw
  patched  the value is HTML-encoded
  echo     honeypot: every path prints the decoded query string raw
JSMH_DIR  optional install sub-directory (e.g. /blog)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("JSMH_MODE", "patched")
DIR = os.environ.get("JSMH_DIR", "")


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
        elif parts.path == DIR + "/wp-content/plugins/js-multihotel/includes/delete_img.php":
            v = parse_qs(parts.query).get("path", [""])[0]
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<html><head><title>Hotel</title></head><body>"
                            '<p>Deleted: %s</p></body></html>' % v)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
