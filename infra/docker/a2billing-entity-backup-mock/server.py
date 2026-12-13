#!/usr/bin/env python3
"""A2Billing A2B_entity_backup.php fingerprint mock (no CVE).

A2B_MODE:
  vuln     <dir>/A2B_entity_backup.php answers 401 + Location: PP_error.php?c=accessdenied; other scripts 404
  patched  the script does not exist (404 everywhere)
  catchall every path answers 401 + Location: PP_error.php?c=accessdenied (the control must keep it clean)
A2B_DIR: install folder, default /admin/Public.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("A2B_MODE", "patched")
DIR = os.environ.get("A2B_DIR", "/admin/Public").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall" or (MODE == "vuln" and path == DIR + "/A2B_entity_backup.php"):
            body = b""
            self.send_response(401)
            self.send_header("Location", "PP_error.php?c=accessdenied")
        else:
            body = b"Not Found"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
