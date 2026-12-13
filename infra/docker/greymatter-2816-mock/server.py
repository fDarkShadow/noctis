#!/usr/bin/env python3
"""Greymatter gm.cgi generator-tag mock (CVE-2005-2816).

GM_MODE: vuln -> gm.cgi carries Greymatter 1.3.1; patched -> Greymatter 1.3.2; echo -> every path answers 200 with a
         generic page
GM_DIR:  install folder, default "/greymatter"; other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GM_MODE", "patched")
DIR = os.environ.get("GM_DIR", "/greymatter").rstrip("/")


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
        if MODE == "echo":
            self._send(200, "<html><head><title>Welcome</title></head><body>Hello</body></html>")
        elif path == DIR + "/gm.cgi":
            ver = "1.3.1" if MODE == "vuln" else "1.3.2"
            self._send(200, '<html><head><META NAME="Generator" CONTENT="Greymatter %s"></head><body>Greymatter</body></html>' % ver)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
