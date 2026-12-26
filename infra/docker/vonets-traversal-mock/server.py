#!/usr/bin/env python3
"""Vonets bridge web server mock. VONETS_MODE: vuln, patched, catchall, other, reflect."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VONETS_MODE", "patched")
TITLE = "Router" if MODE == "other" else "VONETS"
HOME = "<html><head><title>%s</title></head><body>Login</body></html>\n" % TITLE
PASSWD = "root:x:0:0:root:/:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "reflect" and self.path in ("/", "/home.asp"):
            self.send_response(301)
            self.send_header("Location", "http://%s/index" % self.headers.get("Host", ""))
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        elif self.path in ("/", "/home.asp"):
            self._send(200, HOME)
        elif (MODE == "catchall" and self.path.startswith("..")) or (
                MODE in ("vuln", "other", "reflect") and self.path == "../../etc/passwd"):
            self._send(200, PASSWD)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
