#!/usr/bin/env python3
"""Mock for the WordPress Mingle Forum plugin search reflected XSS.

Modes (MINGLE_MODE):
  vuln     search_words written back raw.
  echo     look-alike behind a reflector: raw on the forum search AND every
           other path also echoes the posted form (TN: witness).
  patched  search_words HTML-encoded.
MINGLE_DIR (default /forum): forum page ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MINGLE_MODE", "patched")
BASE = os.environ.get("MINGLE_DIR", "/forum").rstrip("/")
FOOTER = '<div class="wpf-meta">Mingle Forum</div></body></html>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, form):
        u = urllib.parse.urlsplit(self.path)
        if u.path in (BASE + "/", BASE) and "mingleforumaction=search" in u.query:
            words = urllib.parse.parse_qs(form).get("search_words", [""])[0]
            shown = words if MODE in ("vuln", "echo") else html.escape(words)
            self._send(200, "<html><body><h1>Search results</h1>"
                       f"<p>Search results for: {shown}</p>" + FOOTER)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote_plus(form) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self._handle(self.rfile.read(n).decode())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
