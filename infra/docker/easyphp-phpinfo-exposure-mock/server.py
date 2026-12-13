#!/usr/bin/env python3
"""EasyPHP Webserver phpinfo.php exposure mock.

EASYPHP_MODE:
  vuln     /phpinfo.php prints an EasyPHP configuration listing
  patched  /phpinfo.php is gone (404)
  echo     honeypot: every path answers the same configuration listing
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EASYPHP_MODE", "patched")
PAGE = ("<html><head><title>phpinfo()</title></head><body><h1>PHP Version 5.4.3</h1>"
        "<table><tr><td>Server API</td><td>[EasyPHP] 12.1</td></tr>"
        "<tr><td>Loaded Configuration File</td><td>C:\\EasyPHP\\php.ini</td></tr></table>"
        "<h2>Configuration</h2><h2>PHP Core</h2></body></html>")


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
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/phpinfo.php":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
