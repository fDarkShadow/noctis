#!/usr/bin/env python3
"""AVTECH device web server mock (no CVE).

GET /

AVD_MODE
  vuln     Server: Avtech header on every reply
  patched  Server: nginx
  partial  the word Avtech only in the body and a non-Server header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AVD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Avtech" if MODE == "vuln" else "nginx"

    def do_GET(self):
        body = b"<html><body>Login</body></html>"
        if MODE == "partial":
            body = b"<html><body>Avtech camera fan page</body></html>"
        self.send_response(200)
        if MODE == "partial":
            self.send_header("X-Vendor", "Avtech")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
