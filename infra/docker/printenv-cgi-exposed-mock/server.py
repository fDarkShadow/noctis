#!/usr/bin/env python3
"""printenv CGI script exposed mock.

PRINTENV_MODE:
  vuln     /cgi-bin/printenv returns the page, other paths 404
  patched  /cgi-bin/printenv is denied (403)
  echo     honeypot: every path returns the page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRINTENV_MODE", "patched")
BODY = 'DOCUMENT_ROOT="/var/www/html"\nGATEWAY_INTERFACE="CGI/1.1"\nHTTP_HOST="127.0.0.1"\nSERVER_PROTOCOL="HTTP/1.1"\nSERVER_SOFTWARE="Apache/2.4.52 (Ubuntu)"\n'.encode()
PATH = '/cgi-bin/printenv'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, BODY, 'text/plain')
        if path == PATH:
            if MODE == "vuln":
                return self._send(200, BODY, 'text/plain')
            return self._send(403, b"Forbidden")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
