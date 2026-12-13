#!/usr/bin/env python3
"""NanoCMS mock — /nanoCMS/data/pagesdata.txt page data with the administrator password hash.

NANO_MODE:
  vuln     /nanoCMS/data/pagesdata.txt is served, anything else 404
  patched  the data directory is not served (403)
  always   every .txt path under /nanoCMS/data/ returns the data (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NANO_MODE", "patched")
DATA = b'a:1:{i:0;a:2:{s:5:"title";s:4:"home";s:8:"password";s:32:"5f4dcc3b5aa765d61d8327deb882cf99";}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "always" and path.startswith("/nanoCMS/data/") and path.endswith(".txt"):
            return self._send(200, DATA)
        if MODE == "vuln" and path == "/nanoCMS/data/pagesdata.txt":
            return self._send(200, DATA)
        if MODE == "patched" and path.startswith("/nanoCMS/data/"):
            return self._send(403, b"Forbidden")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
