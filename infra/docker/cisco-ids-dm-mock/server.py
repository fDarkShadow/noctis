#!/usr/bin/env python3
"""Cisco IDS Device Manager start page mock.

CIDS_MODE:
  vuln     / serves the Device Manager start page
  patched  / serves a generic page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("CIDS_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/":
            body, code = b"Not found", 404
        elif VULN:
            body, code = b"<html><head><title>Cisco Systems IDS Device Manager</title></head><body>Loading applet</body></html>", 200
        else:
            body, code = b"<html><head><title>Welcome</title></head><body>It works</body></html>", 200
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
