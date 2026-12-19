#!/usr/bin/env python3
"""HTTP Server header mock (no CVE).

HSB_MODE:
  vuln     answers every request with a Server: Apache/2.4.41 (Ubuntu) header
  patched  answers without a Server header
HSB_SERVER  when set, every mode answers with this Server header value
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HSB_MODE", "patched")
# HSB_SERVER: announce this exact Server header value (any mode), for version-banner feeds
SERVER = os.environ.get("HSB_SERVER", "")


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        if SERVER:
            return SERVER
        return "Apache/2.4.41 (Ubuntu)" if MODE == "vuln" else ""

    def send_response(self, code, message=None):
        self.log_request(code)
        self.send_response_only(code, message)
        if MODE == "vuln" or SERVER:
            self.send_header("Server", self.version_string())

    def do_GET(self):
        body = b"<html><body>It works</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
