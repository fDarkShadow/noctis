#!/usr/bin/env python3
"""Horde help.php module parameter XSS mock (CVE-2004-2741).

HD2741_MODE:
  vuln     <dir>/help.php prints the module parameter unencoded in a hidden field
  patched  module is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no Horde text)
HD2741_DIR: Horde folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("HD2741_MODE", "patched")
DIR = os.environ.get("HD2741_DIR", "")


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
        if parts.path == DIR + "/help.php":
            scope = params.get("module", "")
            if MODE != "vuln":
                scope = html.escape(scope, quote=True)
            self._send(200, "<html><head><title>Horde Help</title></head><body>"
                            "<form><input type='hidden' name='module' value=\"%s\"></form><p>Horde</p></body></html>" % scope)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
