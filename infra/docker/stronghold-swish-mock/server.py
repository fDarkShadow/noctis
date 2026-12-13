#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# SWISH_MODE: vuln (/cgi-bin/search discloses the path), patched (404), catchall (every path returns the form)
MODE = os.environ.get("SWISH_MODE", "patched")
PAGE = '<html><form><input type=hidden name=sourcedir value="/usr/local/stronghold/htdocs"></form></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "catchall" or (MODE == "vuln" and p == "/cgi-bin/search"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
