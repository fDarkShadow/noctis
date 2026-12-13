#!/usr/bin/env python3
"""Multi-lingual E-Commerce System mock — index.php lang parameter file inclusion.

MLES_MODE:
  vuln     lang is joined to the language folder without filtering; the "../" steps reach /etc/passwd (a trailing
           NUL is cut like the original does)
  patched  lang must be a known language code: any traversal answers the plain shop page
  echo     honeypot returning a root line for any index.php request whose lang ends in etc/passwd
MLES_DIR  install folder, default "/shop".
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MLES_MODE", "patched")
DIR = os.environ.get("MLES_DIR", "/shop")
BASE = "/var/www/shop/languages"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
FILES = {"/etc/passwd": PASSWD, "/var/www/shop/languages/en.php": "<?php // en ?>"}
HOME = "<html><head><title>Multi-lingual Shop</title></head><body>Welcome</body></html>"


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
        if u.path != DIR + "/index.php":
            return self._send(404, "Not Found")
        lang = unquote(parse_qs(u.query, keep_blank_values=True, encoding="latin-1").get("lang", [""])[0], encoding="latin-1")
        lang = lang.split("\x00")[0]
        if MODE == "echo" and lang.endswith("etc/passwd"):
            return self._send(200, HOME + "\n" + PASSWD)
        if MODE == "vuln" and lang:
            key = posixpath.normpath(BASE + "/" + lang)
            if key in FILES:
                return self._send(200, HOME + "\n" + FILES[key])
        self._send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
