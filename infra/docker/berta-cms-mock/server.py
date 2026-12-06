#!/usr/bin/env python3
"""Berta CMS mock — CVE-2015-2780 (unauthenticated engine/upload.php).

BERTA_MODE:
  vuln      0.8.9b — engine/login.php is the login page, engine/upload.php runs the upload
            handler without a session (JSON error when no file is posted).
  patched   0.8.10b — upload.php requires a session: 401, empty body.
  catchall  not Berta — every path answers 200 with the handler's error text, no login page.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BERTA_MODE", "patched")
VERSION = "0.8.9b" if MODE == "vuln" else "0.8.10b"
ERR = '{"status":0,"error":"Wrong file type or size too big!"}'

LOGIN = ('<!DOCTYPE html><html><head><title>site / login</title></head><body class="xLoginPageBody">'
         '<form name="xLoginForm" action="/engine/login.php" method="post">'
         '<div class="xLoginLogo"><img src="/engine/layout/berta.png" alt="berta v %s" /></div>'
         '<input type="text" name="auth_user" id="auth_user" class="xLoginField" />'
         '<p>berta v %s 2008-2015</p></form></body></html>' % (VERSION, VERSION))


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
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "<html><body>%s</body></html>" % ERR)
        if path == "/engine/login.php":
            return self._send(200, LOGIN)
        if path == "/engine/upload.php":
            if MODE == "vuln":
                return self._send(200, ERR, "application/json")
            return self._send(401, "")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
