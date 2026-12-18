#!/usr/bin/env python3
"""MikroTik RouterOS web interface detection mock (no CVE).

MTK_MODE
  vuln     / current WebFig page (">RouterOS router configuration page<" + "mikrotik<" + ">Login<", version 6.48.6)
  old      / older banner ">mikrotik routeros 3.30 configuration page<"
  title    / "<title>RouterOS</title>" with a "Login:" label
  patched  / nothing identifies the product (404)
  echo     / every path answers the RouterOS page (the absent-path control must suppress it)
  partial  / 200 page carrying only the RouterOS title, no login label
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MTK_MODE", "patched")
PAGES = {
    "vuln": ('<html><head><title>X</title></head><body><h2>RouterOS v6.48.6</h2><h1>RouterOS router configuration page</h1>'
             '<a href="http://www.mikrotik.com">mikrotik</a><button>Login</button></body></html>'),
    "old": ('<html><body><h2>mikrotik routeros 3.30 configuration page</h2>'
            '<div>configuration page</div></body></html>'),
    "title": '<html><head><title>RouterOS</title></head><body><label>Login:</label></body></html>',
    "partial": '<html><head><title>RouterOS</title></head><body>Hello</body></html>',
}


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
            return self._send(200, PAGES["vuln"])
        if path == "/" and MODE in PAGES:
            return self._send(200, PAGES[MODE])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
