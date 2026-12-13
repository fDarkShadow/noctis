#!/usr/bin/env python3
"""Offiria installer path XSS mock (CVE-2014-2689).

OFFIRIA2689_MODE:
  vuln     /installer/index.php/<rest> echoes <rest> unencoded
  patched  the rest of the path is HTML-encoded
  echo     honeypot: every path is echoed unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("OFFIRIA2689_MODE", "patched")
HEAD = '<html><head><title>Offiria</title></head><body><h1>>Offiria Installation<</h1>'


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
        path = unquote(self.path)
        if path.startswith("/installer/index.php/"):
            rest = path[len("/installer/index.php/"):]
            shown = rest if MODE in ("vuln", "echo") else html.escape(rest)
            self._send(200, HEAD + '<form action="/installer/index.php/%s"><input></form></body></html>' % shown)
        elif MODE == "echo":
            self._send(404, HEAD + "Not found %s</body></html>" % path)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
