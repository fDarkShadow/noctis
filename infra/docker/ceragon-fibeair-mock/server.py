#!/usr/bin/env python3
"""Ceragon FibeAir IP-10 web management mock.

CERAGON_MODE: vuln (the cookie ALBATROSS=0-4-11 opens the Users & Groups pages) |
patched (a real login is needed) | blanket (honeypot: the pages are served to everybody)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CERAGON_MODE", "patched")
FRONT = "<html><head><title>Web Management</title></head><body><form action='./responder.fcgi'></form></body></html>"
USERS = "<html><body><h1>Users &amp; Groups</h1><input type='button' value='Add User'><div>System up time: 12 days</div></body></html>"
LOGIN = "<html><body>Please log in</body></html>"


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
        path = urlsplit(self.path).path
        cookie = self.headers.get("Cookie") or ""
        if path == "/":
            self._send(200, FRONT)
        elif path.startswith("/responder.fcgi"):
            if MODE == "blanket" or (MODE == "vuln" and "ALBATROSS=0-4-11" in cookie):
                self._send(200, USERS)
            else:
                self._send(200, LOGIN)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
