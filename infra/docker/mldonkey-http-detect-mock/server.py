#!/usr/bin/env python3
"""MLDonkey web interface mock (no CVE).

GET /

MLDHD_MODE
  vuln     401 with Server: MLDonkey/2.9.7
  patched  404 with Server: nginx
  partial  200 with Server: Apache (FP guard: no product name)
  failure  401 with a Server header that names MLDonkey and "failure"
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MLDHD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, server, body="x"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            return self._send(401, "MLDonkey/2.9.7", "Authorization required")
        if MODE == "failure":
            return self._send(401, "MLDonkey/2.9.7 failure", "Authorization required")
        if MODE == "partial":
            return self._send(200, "Apache", "<html><title>Welcome</title></html>")
        self._send(404, "nginx", "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
