#!/usr/bin/env python3
"""NASdeluxe NDL-2400R web interface fingerprint mock (no CVE).

NASDELUXE_MODE:
  vuln     / serves the NDL-2400R start page, other paths 404
  patched  / serves another product's page
  echo     honeypot: every path serves the NDL-2400R page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NASDELUXE_MODE", "patched")
PAGE = ("<html><head><title>NASdeluxe NDL-2400R</title></head><body>"
        "<a href=\"/usr/usrgetform.html?name=index\">Login</a></body></html>")
OTHER = "<html><head><title>Storage Manager</title></head><body>Welcome</body></html>"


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
        if MODE == "echo" or (MODE == "vuln" and self.path == "/"):
            return self._send(200, PAGE)
        if self.path == "/":
            return self._send(200, OTHER)
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
