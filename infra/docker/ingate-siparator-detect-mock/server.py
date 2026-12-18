#!/usr/bin/env python3
"""Ingate SIParator web server detection mock (no CVE).

GET /

INGATE_MODE
  vuln     Server: Ingate-SIParator/5.0.3 on every response
  patched  Server: Apache
  partial  Server: Ingate-Firewall (other product; FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("INGATE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    def log_message(self, *args):
        pass

    def version_string(self):
        return {"vuln": "Ingate-SIParator/5.0.3", "partial": "Ingate-Firewall/1.0"}.get(MODE, "Apache")

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><body>ok</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
