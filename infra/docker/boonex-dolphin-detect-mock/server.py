#!/usr/bin/env python3
"""BoonEx Dolphin web interface exposed mock (no CVE).

GET /administration/profiles.php

DOL_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  home     only /index.php answers, with a Dolphin JavaScript helper
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DOL_MODE", "patched")
PAGE = "<html><head><title>Login</title></head><body>Dolphin by boonex <input id=\"admin_username\"><input id=\"admin_password\"></body></html>"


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
        if path == "/administration/profiles.php":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if path == "/index.php" and MODE == "home":
            return self._send(200, "<html><head><script src=\"/js/BxDolVoting.js\"></script></head><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
