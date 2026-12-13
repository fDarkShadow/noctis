#!/usr/bin/env python3
"""ASUS RT-N56U web manager mock.

RT56U_MODE:
  vuln     "/" asks for Basic auth (realm RT-N56U), /Nologin.asp is served without authentication
  patched  same router, /Nologin.asp asks for Basic auth as well
  catchall "/" asks for Basic auth (realm RT-N56U) but every other URL returns the Nologin page markers
  echo     every URL returns the Nologin page markers with 200 (no Basic realm on "/")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("RT56U_MODE", "patched")
PAGE = ("<html><body><h1>ASUS Wireless Router Web Manager</h1>"
        "<p>Login user IP: 192.168.1.5</p><p>You cannot Login unless logout another user first</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _auth(self):
        b = b"Unauthorized"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="RT-N56U"')
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "catchall" and path != "/":
            return self._send(200, PAGE)
        if path == "/Nologin.asp" and MODE == "vuln":
            return self._send(200, PAGE)
        return self._auth()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
