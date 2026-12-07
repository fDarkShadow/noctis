#!/usr/bin/env python3
"""Acora CMS admin login mock — reflected XSS (CVE-2013-4722).

Environment:
  ACORA_MODE   vuln | patched (default)
                 vuln:    username is echoed raw into the page
                 patched: username is HTML-escaped
  ACORA_DIR    install path ("" = web root, or "/AcoraCMS")
  ACORA_PAGE   default | reflector
                 reflector: not Acora CMS — a generic page that echoes the
                 query value raw (no Acora banner)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ACORA_MODE", "patched")
DIR = os.environ.get("ACORA_DIR", "").rstrip("/")
PAGE = os.environ.get("ACORA_PAGE", "default")


def login_page(user):
    val = user if MODE == "vuln" else html.escape(user, quote=True)
    return ('<html><head><title>Acora CMS</title></head><body>'
            '<div class="hdr">Welcome to the Acora CMS web-based administration</div>'
            '<div class="msg">Login failed for %s</div>'
            '<form method="post"><input name="username"><input type="password" name="password"></form>'
            '<p>&copy; cm3 Acora CMS</p></body></html>' % val)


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

    def do_GET(self):
        u = urlsplit(self.path)
        user = parse_qs(u.query).get("username", [""])[0]
        if u.path == DIR + "/Admin/login/default.asp":
            if PAGE == "reflector":
                self._send(200, "<html><head><title>Echo</title></head><body>%s</body></html>" % user)
            else:
                self._send(200, login_page(user))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
