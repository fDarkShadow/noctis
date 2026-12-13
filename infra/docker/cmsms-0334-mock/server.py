#!/usr/bin/env python3
"""CMS Made Simple installer default_cms_lang reflected XSS mock (CVE-2014-0334, CVE-2014-2092).

CMSMS_MODE:
  vuln     POST <dir>/install/index.php?sessiontest=1 prints default_cms_lang raw (needs the PHPSESSID cookie)
  patched  default_cms_lang is HTML-encoded
  echo     honeypot without the product name: every path prints its request body
CMSMS_DIR: install folder, default "/cms"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CMSMS_MODE", "patched")
DIR = os.environ.get("CMSMS_DIR", "/cms")
PAGE = DIR + "/install/index.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "PHPSESSID=%s; path=/" % cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode() if n else ""

    def _page(self, lang=""):
        return ('<html><body><h2><a href="https://www.cmsmadesimple.org">CMS Made Simple</a> installation</h2>'
                '<form method="post"><input type="hidden" name="default_cms_lang" value=\'%s\'>'
                '<input type="submit" name="submit"></form></body></html>' % lang)

    def do_GET(self):
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % self.path)
            return
        if urlsplit(self.path).path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        self._send(200, self._page(), cookie="a1b2c3d4e5f6")

    def do_POST(self):
        body = self._body()
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % body)
            return
        if urlsplit(self.path).path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if "PHPSESSID=" not in (self.headers.get("Cookie") or ""):
            self._send(200, self._page())
            return
        lang = parse_qs(body).get("default_cms_lang", [""])[0]
        if MODE != "vuln":
            lang = html.escape(lang)
        self._send(200, self._page(lang))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
