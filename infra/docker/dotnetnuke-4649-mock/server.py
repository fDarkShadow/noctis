#!/usr/bin/env python3
"""DotNetNuke __dnnVariable parameter XSS mock (CVE-2013-4649).

DNN4649_MODE:
  vuln     <dir>/ copies the DECODED __dnnVariable value into the page (hidden field) next to the usual
           ASP.NET form action holding the raw, encoded query string
  patched  only the ASP.NET form action copy of the raw query string (no decoded value)
  echo     honeypot: every path prints the decoded query string
DNN4649_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DNN4649_MODE", "patched")
DIR = os.environ.get("DNN4649_DIR", "")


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
            self._send(200, "<html><body>DotNetNuke %s</body></html>" % html.escape(unquote(parts.query)))
            return
        if parts.path.rstrip("/") != DIR.rstrip("/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        action = html.escape(self.path)
        var = parse_qs(parts.query).get("__dnnVariable", [""])[0] if MODE == "vuln" else ""
        self._send(200, '<html><head><meta name="GENERATOR" content="DotNetNuke " /></head><body>'
                   '<form method="post" action="%s"><input type="hidden" name="__dnnVariable" '
                   'id="__dnnVariable" value="%s" /></form></body></html>' % (action, html.escape(var)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
