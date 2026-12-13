#!/usr/bin/env python3
"""Afian Document Manager mock — /filemanager/index.php login page and /filemanager/css/includer.php?files=<name>.

AFN_MODE:
  vuln     includer.php returns the named file; includer.php itself carries the Zend encoder header
  patched  includer.php ignores the files parameter (empty reply)
  always   every request returns the login page and a Zend-headed body (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("AFN_MODE", "patched")
LOGIN = "<html><head><title>Afian Document Manager - Login</title></head><body>login</body></html>"
ZEND = "<?php @Zend;\n//001234\n?>encoded"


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
        u = urlsplit(self.path)
        if MODE == "always":
            return self._send(200, LOGIN + ZEND)
        if u.path == "/filemanager/index.php":
            return self._send(200, LOGIN)
        if u.path == "/filemanager/css/includer.php":
            f = parse_qs(u.query).get("files", [""])[0]
            if MODE == "vuln" and f == "includer.php":
                return self._send(200, ZEND)
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
