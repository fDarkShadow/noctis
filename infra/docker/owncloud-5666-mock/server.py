#!/usr/bin/env python3
"""ownCloud 4.x bookmarks PATH_INFO XSS mock (CVE-2012-5666).

Reconstructed from the ownCloud 4.5.4 sources: OC_Util::checkLoggedIn() answers a logged-out request with
"Location: <base>/index.php?redirect_url=<urlencoded request URI>", and the login template prints that
redirect_url, unchanged, into <input type="hidden" name="redirect_url" value="...">.

OC_MODE:
  vuln     redirect + unescaped redirect_url in the login form
  patched  redirect + HTML-encoded redirect_url
  echo     catch-all login: every path (not only the bookmarks app) is redirected to the login page
OC_DIR: install folder, default "/owncloud"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OC_MODE", "patched")
DIR = os.environ.get("OC_DIR", "/owncloud")


def login(value):
    return ('<html><head><title>ownCloud</title></head><body><form method="post"><fieldset>'
            '<input type="hidden" name="redirect_url" value="%s" /><input type="text" name="user" />'
            "</fieldset></form></body></html>" % value)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        # self.path is the raw request target, like PHP's REQUEST_URI
        if MODE == "echo" and parts.path != DIR + "/index.php":
            self._send(302, "", {"Location": "%s/index.php?redirect_url=%s" % (DIR, quote(self.path, safe=""))})
        elif parts.path == DIR + "/apps/bookmarks/index.php":
            self._send(302, "", {"Location": "%s/index.php?redirect_url=%s" % (DIR, quote(self.path, safe=""))})
        elif parts.path == DIR + "/index.php":
            value = parse_qs(parts.query).get("redirect_url", [""])[0]
            self._send(200, login(value if MODE != "patched" else html.escape(value)))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
