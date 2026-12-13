#!/usr/bin/env python3
"""Joomla! 1.0.x com_search ordering parameter XSS mock (CVE-2011-0005).

JOOMLA0005_MODE:
  vuln     <dir>/index.php?option=com_search prints the ordering parameter unencoded inside an attribute
  patched  ordering is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
JOOMLA0005_DIR: Joomla folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA0005_MODE", "patched")
DIR = os.environ.get("JOOMLA0005_DIR", "")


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
        if parts.path != DIR + "/index.php" or params.get("option") != "com_search":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        ordering = params.get("ordering", "newest")
        if MODE != "vuln":
            ordering = html.escape(ordering)
        self._send(200, '<html><body><form><input type="hidden" name="ordering" value="%s"></form></body></html>' % ordering)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
