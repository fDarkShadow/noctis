#!/usr/bin/env python3
"""Ariadne loader.php/system/ path reflection mock.

ARIADNE_MODE
  vuln     loader.php/system/<tail> writes the path unescaped; other paths 404
  patched  the path is escaped
  echo     every path writes the request path unescaped (the absent-script control must catch it)
ARIADNE_DIR  install directory (default /ariadne)
"""
import os, html
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ARIADNE_MODE", "patched")
DIR = os.environ.get("ARIADNE_DIR", "/ariadne")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path
        page = "<html><body>%s<p>Ariadne is free software</p></body></html>"
        if MODE == "echo":
            return self._send(200, page % p)
        if p in (DIR + "/", DIR) :
            return self._send(200, '<html><body><a href="%s/loader.php/system/">start</a></body></html>' % DIR)
        if p.startswith(DIR + "/loader.php/system/"):
            return self._send(200, page % (p if MODE == "vuln" else html.escape(p)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
