#!/usr/bin/env python3
"""ownCloud login page mock — redirect_url reflected XSS (CVE-2012-2269, ownCloud < 3.0.3).

Environment:
  OWNCLOUD_MODE   vuln | patched (default)
                    vuln:    redirect_url is echoed raw into the hidden input
                    patched: redirect_url is HTML-escaped
  OWNCLOUD_DIR    install path ("" = web root, or "/owncloud")
  OWNCLOUD_PAGE   default | reflector
                    reflector: not ownCloud — a generic page that echoes every
                    query value raw (no ownCloud title)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("OWNCLOUD_MODE", "patched")
DIR = os.environ.get("OWNCLOUD_DIR", "").rstrip("/")
PAGE = os.environ.get("OWNCLOUD_PAGE", "default")


def login_page(redirect):
    val = redirect if MODE == "vuln" else html.escape(redirect, quote=True)
    return ('<!DOCTYPE html><html><head><title>ownCloud</title></head><body>'
            '<form method="post"><fieldset><legend>Login</legend>'
            '<input type="hidden" name="redirect_url" value="%s" />'
            '<input type="text" name="user" /><input type="password" name="password" />'
            '</fieldset></form>'
            '<p class="info"><a href="http://owncloud.org/">ownCloud</a> - web services under your control</p>'
            '</body></html>' % val)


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
        q = parse_qs(u.query)
        redirect = q.get("redirect_url", [""])[0]
        if u.path in (DIR + "/index.php", DIR + "/", DIR or "/"):
            if PAGE == "reflector":
                self._send(200, "<html><head><title>Echo</title></head><body>%s</body></html>" % redirect)
            else:
                self._send(200, login_page(redirect))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
