#!/usr/bin/env python3
"""Roundcube Webmail web interface detected mock (no CVE).

GET /, /roundcube/, /webmail/, /mail/

RCDET_MODE
  vuln     ['/roundcube/'] carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("RCDET_MODE", "patched")
PAGE = "<html><head><title>Roundcube Webmail :: Welcome to Roundcube Webmail</title></head><body><input name=\"_user\" id=\"rcmloginuser\"><input name=\"_pass\" id=\"rcmloginpwd\"><script>var rcmail = new rcube_webmail();</script></body></html>"
SERVED = ["/roundcube/"]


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
        if path in SERVED:
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
