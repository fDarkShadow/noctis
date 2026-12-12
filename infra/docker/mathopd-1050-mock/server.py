#!/usr/bin/env python3
"""Mock Mathopd for CVE-2012-1050 (Server header version fingerprint).

MATHOPD_VERSION  - version announced in "Server: Mathopd/<v>" (default 1.5p6 in vuln mode, 1.5p7 otherwise)
MATHOPD_SERVER   - full Server header override (e.g. "Apache/2.4.57" to prove the product gate)
The page body always mentions "Mathopd/1.5p6" to show the match is scoped to the Server header.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MATHOPD_MODE", "patched")
VERSION = os.environ.get("MATHOPD_VERSION", "1.5p6" if MODE == "vuln" else "1.5p7")
SERVER = os.environ.get("MATHOPD_SERVER", "Mathopd/" + VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b"<html><body>Welcome. Mathopd/1.5p6 notes</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
