#!/usr/bin/env python3
"""Fiyo CMS comment form name XSS mock (CVE-2014-4032).

FIYO_MODE:
  vuln     POST <dir>/about prints the name raw inside the comment form
  patched  the name is HTML-encoded
  echo     catch-all: every POST (any path) prints the name raw; login.php is served at <dir>/login.php
FIYO_DIR: install folder, default "" (web root); other paths answer 404 (echo answers POST everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("FIYO_MODE", "patched")
DIR = os.environ.get("FIYO_DIR", "").rstrip("/")
NOT_FOUND = "<html><body><h1>Not Found</h1></body></html>"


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
        if self.path.split("?")[0] == DIR + "/login.php":
            self._send(200, "<html><head><title>Login</title></head><body><h1>Fiyo CMS</h1></body></html>")
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if MODE != "echo" and self.path.split("?")[0] != DIR + "/about":
            self._send(404, NOT_FOUND)
            return
        name = form.get("name", [""])[0]
        if MODE == "patched":
            name = html.escape(name)
        self._send(200, '<html><body><h2>About Fiyo CMS</h2><form method="post">'
                   '<input name="name" value="%s" /></form></body></html>' % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
