#!/usr/bin/env python3
"""CommuniGate Pro web server mock (no CVE).

GET /

CGD_MODE
  vuln     Server: CommuniGatePro/6.3.8
  patched  Server: nginx
  partial  CommuniGatePro only in the body and a non-Server header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CGD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "CommuniGatePro/6.3.8" if MODE == "vuln" else "nginx"

    def do_GET(self):
        body = b"<html><body>Login</body></html>"
        if MODE == "partial":
            body = b"<html><body>CommuniGatePro/6.3.8 fan page</body></html>"
        self.send_response(200)
        if MODE == "partial":
            self.send_header("X-Vendor", "CommuniGatePro/6.3.8")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
