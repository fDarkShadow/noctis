#!/usr/bin/env python3
"""Mock for the vBulletin vb_test.php test script.

VBTEST_MODE
  vuln    : /forum/vb_test.php is served.
  patched : the script was removed (404).
  blanket : the page for every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VBTEST_MODE", "patched")
PAGE = "<html><head><title>vBulletin Test Script</title></head><body>PHP version: 8.1</body></html>"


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
        if MODE == "blanket" or (MODE == "vuln" and self.path == "/forum/vb_test.php"):
            self._send(200, PAGE)
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
