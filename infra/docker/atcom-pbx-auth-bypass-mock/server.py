#!/usr/bin/env python3
"""ATCOM IP PBX cookie authentication bypass mock (no CVE).

ATCOM_MODE:
  vuln     /admin/index.html is served when the request carries the cookie username=admin, else a redirect to the login
  patched  the cookie is ignored (always redirected)
  open     honeypot: the admin page is served to everyone
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ATCOM_MODE", "patched")
LOGIN = ("<html><head><title>ATCOM IP PBX Login</title></head><body>ATCOM IP PBX Login"
         "<footer>ATCOM All Rights Reserved</footer></body></html>")
ADMIN = ("<html><body><table><tr><td>Kernel Version</td><td>2.6.30</td></tr></table>"
         "<input type=\"button\" value=\"Apply Changes\"></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            return self._send(200, LOGIN)
        if path == "/admin/index.html":
            granted = "username=admin" in self.headers.get("Cookie", "")
            if MODE == "open" or (MODE == "vuln" and granted):
                return self._send(200, ADMIN)
            return self._send(302, "", {"Location": "/"})
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
