#!/usr/bin/env python3
"""vqServer administrative port mock (no CVE).

GET /

VQSRV_MODE
  vuln     401, Server: vqServer/1.9.55, Basic realm=/
  patched  404 from another server
  partial  401 Basic realm=/ from another Server header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VQSRV_MODE", "patched")


SERVER = {"vuln": "vqServer/1.9.55", "partial": "Apache/2.4.57"}.get(MODE, "nginx")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b"Unauthorized"
        if MODE in ("vuln", "partial"):
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Basic realm=/")
        else:
            self.send_response(404)
            body = b"Not found"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
