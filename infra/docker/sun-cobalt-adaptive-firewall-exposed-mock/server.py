#!/usr/bin/env python3
"""Sun Cobalt Adaptive Firewall start page mock.

COBALT_MODE
  vuln     / answers the start page (title + "One moment please"); other paths 404
  patched  every path 404
  blanket  every path answers the start page (the absent-page control must catch it)
  title    / answers a page with the title only (no loading text): must not be reported
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COBALT_MODE", "patched")
PAGE = "<html><head><title>Sun Cobalt Adaptive Firewall</title></head><body>One moment please...<applet code=fw></applet></body></html>"
TITLE_ONLY = "<html><head><title>Sun Cobalt Adaptive Firewall</title></head><body>Welcome</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "blanket" or (MODE == "vuln" and self.path == "/"):
            return self._send(200, PAGE)
        if MODE == "title" and self.path == "/":
            return self._send(200, TITLE_ONLY)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
