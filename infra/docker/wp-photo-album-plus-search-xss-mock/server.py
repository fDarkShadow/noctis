#!/usr/bin/env python3
"""WordPress WP Photo Album Plus search photos mock (no CVE).

GET  <dir>/?page_id=8                               album page (wppaPreviousPhoto script)
POST <dir>/?page_id=8   wppa-searchstring=<value>   value echoed into the album page

WPAP_MODE:
  vuln     wppa-searchstring is printed unencoded
  patched  wppa-searchstring is HTML-escaped
  echo     honeypot: every path prints every posted/query value unencoded (no plugin script)
WPAP_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPAP_MODE", "patched")
DIR = os.environ.get("WPAP_DIR", "")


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

    def _handle(self, form):
        u = urlsplit(self.path)
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(list(params.values()) + list(form.values())))
        if u.path not in (DIR + "/", DIR) or params.get("page_id") != "8":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        s = form.get("wppa-searchstring", "")
        if MODE != "vuln":
            s = html.escape(s)
        extra = "<p>Search results for: %s</p>" % s if s else ""
        self._send(200, "<html><body><h1>Album</h1>%s<script>var wppaPreviousPhoto = 0;</script></body></html>" % extra)

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._handle(dict(parse_qsl(self.rfile.read(n).decode(errors="replace"), keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
