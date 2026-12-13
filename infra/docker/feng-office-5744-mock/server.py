#!/usr/bin/env python3
"""Feng Office mock — login page ref_ parameter XSS (CVE-2013-5744).

FENG5744_MODE:
  vuln     the login page prints the ref_abc parameter unencoded
  patched  ref_abc is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no application menu)
FENG5744_DIR: install directory, default "" (web root); other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FENG5744_MODE", "patched")
BASE = os.environ.get("FENG5744_DIR", "").rstrip("/")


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
        if parts.path != BASE + "/index.php" or params.get("c") != "access":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        ref_abc = params.get("ref_abc", "")
        if MODE != "vuln":
            ref_abc = html.escape(ref_abc)
        self._send(200, "<html><head><title>Feng Office - Login</title></head><body>"
                        '<form method="post" action="index.php?c=access&amp;a=login">'
                        '<input type="hidden" name="ref_abc" value="%s">'
                        '<input name="login"><input type="password" name="password"></form>'
                        "<p>Feng Office</p></body></html>" % ref_abc)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
