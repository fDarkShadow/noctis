#!/usr/bin/env python3
"""IBM HTTP Server banner mock (CVE-2011-1360).

IBMHTTP_MODE:
  vuln     Server: IBM_HTTP_Server/2.0.42
  patched  Server: IBM_HTTP_Server/6.1.0.47
  other    Server: Apache/2.0.43 (an Apache that is not IBM HTTP Server, must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IBMHTTP_MODE", "patched")
SERVER = {
    "vuln": "IBM_HTTP_Server/2.0.42",
    "patched": "IBM_HTTP_Server/6.1.0.47",
    "other": "Apache/2.0.43 (Unix)",
}.get(MODE, "IBM_HTTP_Server/6.1.0.47")


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b"<html><body><h1>It works</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
