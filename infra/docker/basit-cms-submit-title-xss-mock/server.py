#!/usr/bin/env python3
"""Basit CMS Submit module title mock (no CVE).

GET <dir>/modules/Submit/index.php?op=pre&title=<v>   title printed into the page

BCM_MODE:
  vuln     title is printed unencoded
  patched  title is HTML-escaped
  echo     honeypot: every path prints every query value unencoded 
BCM_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BCM_MODE", "patched")
DIR = os.environ.get("BCM_DIR", "")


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
        u = urlsplit(self.path)
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/modules/Submit/index.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        cb = params.get("title", "")
        if MODE != "vuln":
            cb = html.escape(cb)
        self._send(200, "<html><body><h2>Submit news</h2><p>%s</p></body></html>" % cb)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
