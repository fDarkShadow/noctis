#!/usr/bin/env python3
"""Nordex Control 2 login userName XSS mock (CVE-2014-5408).

NORDEX5408_MODE:
  vuln     <dir>/index_en.jsp serves the login form; POST <dir>/login prints userName unencoded
  patched  userName is HTML-encoded
  echo     honeypot: the login page is served and every POST prints every submitted value unencoded
NORDEX5408_DIR: install folder, default "" (web root); other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NORDEX5408_MODE", "patched")
DIR = os.environ.get("NORDEX5408_DIR", "").rstrip("/")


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
        if urlsplit(self.path).path != DIR + "/index_en.jsp":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        self._send(200, (
            "<html><head><title>Wind Farm Portal</title></head><body>"
            "<h1>Nordex Control 2</h1><h2>Wind Farm Portal</h2>"
            '<form name="login" method="POST" action="%s/login">'
            '<input name="userName"><input name="pw" type="password"></form></body></html>' % DIR))

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        params = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        if urlsplit(self.path).path != DIR + "/login":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>Login failed: %s</body></html>" % " ".join(params.values()))
            return
        value = params.get("userName", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><body>Login failed for user %s</body></html>" % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
