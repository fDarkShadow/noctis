#!/usr/bin/env python3
"""Tripwire for Web Pages banner mock. TW_MODE: vuln (Server: Apache/1.3.12 Intrusion/1.3) | patched (Server: Apache/2.4)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("TW_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache/1.3.12 Intrusion/1.3" if VULN else "Apache/2.4"

    def do_GET(self):
        body = b"<html><body>It works</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
