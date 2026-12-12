#!/usr/bin/env python3
"""User-Friendly SVN login field reflected XSS mock (CVE-2014-4719).

USVN_MODE:
  vuln     POST <dir>/login/index.php prints the login field raw
  patched  the login field is HTML-encoded
  echo     honeypot without the USVN title: every path prints its request body
USVN_DIR: install folder, default "/usvn"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("USVN_MODE", "patched")
DIR = os.environ.get("USVN_DIR", "/usvn")
PAGE = DIR + "/login/index.php"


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

    def _page(self, error=""):
        return ("<html><head><title>USVN</title></head><body><h1>Welcome to USVN</h1>%s"
                '<form method="post"><input name="login"><input name="password" type="password"></form>'
                "</body></html>" % error)

    def do_GET(self):
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % self.path)
            return
        if urlsplit(self.path).path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        self._send(200, self._page())

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % body)
            return
        if urlsplit(self.path).path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        login = parse_qs(body).get("login", [""])[0]
        if MODE != "vuln":
            login = html.escape(login)
        self._send(200, self._page("<p class=\"error\">Unknown user %s</p>" % login))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
