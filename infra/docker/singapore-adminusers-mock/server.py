#!/usr/bin/env python3
"""Singapore gallery adminusers.csv disclosure mock.

SINGAPORE_CSV_MODE:
  vuln     /singapore/data/adminusers.csv returns the default administrator line, other files 404
  patched  the data directory is denied (403)
  echo     honeypot: every /singapore/data/*.csv returns the administrator line
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SINGAPORE_CSV_MODE", "patched")
CSV = 'admin,5f4dcc3b5aa765d61d8327deb882cf99,"Administrator","Default administrator account"\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p.startswith("/singapore/data/") and p.endswith(".csv"):
            if MODE == "patched":
                return self._send(403, "Forbidden")
            if MODE == "echo" or p == "/singapore/data/adminusers.csv":
                return self._send(200, CSV)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
