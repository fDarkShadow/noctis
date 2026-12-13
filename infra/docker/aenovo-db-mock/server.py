#!/usr/bin/env python3
"""aeNovo mock — /dbase/aeNovo1.mdb Access database download.

AENOVO_MODE:
  vuln     /dbase/aeNovo1.mdb is served as an Access file, anything else 404
  patched  the file is not served (404)
  always   every .mdb path returns an Access file (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AENOVO_MODE", "patched")
MDB = b"\x00\x01\x00\x00Standard Jet DB\x00\x01"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "always" and path.endswith(".mdb"):
            return self._send(200, MDB, "application/x-msaccess")
        if MODE == "vuln" and path == "/dbase/aeNovo1.mdb":
            return self._send(200, MDB, "application/x-msaccess")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
