#!/usr/bin/env python3
"""Zen Cart redirect goto open redirect mock.

ZENCART_MODE:
  vuln     /zencart/index.php?main_page=redirect&action=url&goto=X answers 302 to http://X
  patched  the redirect page only redirects to the shop home page
  echo     honeypot: every path answers 302 to the goto value
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZENCART_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        goto = parse_qs(u.query).get("goto", [""])[0]
        if MODE == "echo" and goto:
            return self._send(302, "", "http://" + goto)
        if u.path != "/zencart/index.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and goto:
            return self._send(302, "", "http://" + goto)
        self._send(302, "", "/zencart/index.php")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
