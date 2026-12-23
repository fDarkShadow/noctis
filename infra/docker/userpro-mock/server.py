#!/usr/bin/env python3
"""WordPress serving the UserPro readme (CVE-2026-120523).

USERPRO_MODE: vuln (5.1.17), patched (5.1.18), other (an add-on's readme under the same path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("USERPRO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = 404, "Not found"
        if self.path == "/wp-content/plugins/userpro/readme.txt":
            code = 200
            title = "UserPro Media Manager" if MODE == "other" else "UserPro - Community and User Profile"
            tag = "5.1.18" if MODE == "patched" else "5.1.17"
            body = "=== %s ===\nStable tag: %s\n" % (title, tag)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
