#!/usr/bin/env python3
"""Acora CMS login page cookie flags mock (CVE-2013-4725).

ACORA4725_MODE
  vuln     the login page sets ASPSESSIONID and a second cookie without Secure.
  patched  every cookie carries Secure (and HttpOnly).
  mixed    one cookie has Secure, the other does not (still vulnerable: any cookie counts).
  other    not Acora CMS: a generic login page that sets a cookie without Secure (no banner).
ACORA4725_DIR: install folder, default "" (web root); other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ACORA4725_MODE", "patched")
DIR = os.environ.get("ACORA4725_DIR", "").rstrip("/")
BANNER = "Welcome to the Acora CMS web-based administration"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.split("?")[0] != DIR + "/Admin/login/default.asp":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = ("<html><body>%s</body></html>" % ("Generic login" if MODE == "other" else BANNER)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        if MODE in ("vuln", "other"):
            self.send_header("Set-Cookie", "ASPSESSIONIDQQQ=ABCDEF; path=/")
            self.send_header("Set-Cookie", "SecureLang=en; path=/")
        elif MODE == "mixed":
            self.send_header("Set-Cookie", "ASPSESSIONIDQQQ=ABCDEF; path=/; Secure; HttpOnly")
            self.send_header("Set-Cookie", "cm3lang=en; path=/")
        else:
            self.send_header("Set-Cookie", "ASPSESSIONIDQQQ=ABCDEF; path=/; Secure; HttpOnly")
            self.send_header("Set-Cookie", "cm3lang=en; path=/; Secure")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
