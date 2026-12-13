#!/usr/bin/env python3
"""C2S DVR web management mock.

C2S_MODE: vuln (read.cgi?page=2 served without login) | patched (it answers a login error) |
blanket (honeypot: every CGI answers the configuration page)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("C2S_MODE", "patched")
FRONT = "<html><body><img src='cash.png'><script>alert('password error')</script></body></html>"
CONFIG = ("var pw_adminpw = 'mock-not-a-secret';\nvar pw_userpw = 'mock-user';\n"
          "var pw_autolock = '0';\nvar pw_enflag = '1';\n")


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
        if path == "/":
            self._send(200, FRONT)
        elif path.startswith("/cgi-bin/"):
            if MODE == "blanket" or (MODE == "vuln" and path == "/cgi-bin/read.cgi"):
                self._send(200, CONFIG)
            else:
                self._send(404, "Not Found")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
