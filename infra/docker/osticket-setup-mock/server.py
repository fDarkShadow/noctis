#!/usr/bin/env python3
"""osTicket mock — /osticket/setup.php installer page.

OST_MODE:
  vuln     setup.php returns the osTicket installation page
  patched  setup.php is removed (404)
  always   every request returns the installation page (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OST_MODE", "patched")
PAGE = "<html><head><title>osTicket Install</title></head><body>osTicket installer</body></html>"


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
        if MODE == "always" or (MODE == "vuln" and p == "/osticket/setup.php"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
