#!/usr/bin/env python3
"""EverShop customer address API (CVE-2026-115323): 2.1.2 runs PATCH anonymously, 2.2.1 answers 401."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("EVERSHOP_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("EVERSHOP_CATCHALL", "") == "1"
ROUTE = re.compile(r"^/api/customers/[^/]+/addresses/[^/]+$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("X-Powered-By", "Express")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PATCH(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if CATCHALL or ROUTE.match(self.path):
            if VULN_MODE:
                self._send(400, '{"error":{"status":400,"message":"Invalid customer"}}')
            else:
                self._send(401, '{"error":{"status":401,"message":"Unauthorized"}}')
        else:
            self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
