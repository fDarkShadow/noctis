#!/usr/bin/env python3
"""PHP 3 missing script path disclosure mock.

PHP3_MODE:
  vuln     a missing .php3 script answers with the PHP 3 'Unable to open' error
  patched  a missing script answers a plain 404 page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PHP3_MODE", "patched")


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
        p = urlsplit(self.path).path
        if MODE == "vuln" and p.endswith(".php3"):
            return self._send(200, "<br>\n<b>Warning</b>: Unable to open /var/www/html%s in <b>Unknown</b> on line <b>0</b><br>\n" % p)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
