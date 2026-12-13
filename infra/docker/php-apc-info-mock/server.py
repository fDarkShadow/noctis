#!/usr/bin/env python3
"""Mock for an APC / APCu INFO page left in the web root.

APCINFO_MODE
  vuln    : /apc.php and /cache/apcu.php serve the APCu INFO page.
  patched : the scripts are not there (404).
  blanket : the INFO page for every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("APCINFO_MODE", "patched")
PAGE = "<html><head><title>APCu INFO</title></head><body>APCu Version Information</body></html>"
HOME = "<html><head><title>Home</title></head><body>Welcome</body></html>"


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
        path = self.path.partition("?")[0]
        if MODE == "blanket":
            self._send(200, PAGE)
        elif MODE == "vuln" and path in ("/apc.php", "/cache/apcu.php"):
            self._send(200, PAGE)
        elif path == "/index.php":
            self._send(200, HOME)
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
