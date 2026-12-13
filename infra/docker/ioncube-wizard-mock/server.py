#!/usr/bin/env python3
"""ionCube loader-wizard.php mock. IONCUBE_MODE: vuln (page=phpinfo prints phpinfo()), patched (parameter ignored),
always (phpinfo() output for every request -> the plain control suppresses). IONCUBE_DIR: app directory (default /ioncube)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("IONCUBE_MODE", "patched")
APPDIR = os.environ.get("IONCUBE_DIR", "/ioncube").rstrip("/")
INFO = (b"<!DOCTYPE html><html><head><title>phpinfo()</title></head><body><h1 class=p>PHP Version 5.3.3</h1>"
        b"<h2>Configuration</h2></body></html>")
PAGE = b"<html><head><title>ionCube Loader Wizard</title></head><body>Loader wizard</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path != APPDIR + "/loader-wizard.php":
            return self._send(404, b"Not found")
        page = parse_qs(u.query).get("page", [""])[0]
        if MODE == "always" or (MODE == "vuln" and page == "phpinfo"):
            return self._send(200, INFO)
        self._send(200, PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
