#!/usr/bin/env python3
"""EdgeCore ES3526XA web manager detection mock (no CVE).

EGXD_MODE:
  vuln     /: 401 with WWW-Authenticate: Basic realm="SMC6128L2"
  lower    /: 401 with the realm spelled in lower case
  patched  /: 404
  other    /: 401 with another realm (must not match)
  open     /: 200 without any challenge
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EGXD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, realm=None):
        data = body.encode()
        self.send_response(code)
        if realm:
            self.send_header("WWW-Authenticate", 'Basic realm="%s"' % realm)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            if MODE == "vuln":
                return self._send(401, "Unauthorized", "SMC6128L2")
            if MODE == "lower":
                return self._send(401, "Unauthorized", "smc6128l2")
            if MODE == "other":
                return self._send(401, "Unauthorized", "Router")
            if MODE == "open":
                return self._send(200, "<html><body>Welcome</body></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
