#!/usr/bin/env python3
"""WordPress with the WPGYM plugin readme.

WPGYM_VERSION: Stable tag of the readme. WPGYM_MODE=other: another plugin in the gym-management folder.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPGYM_MODE", "patched")
VERSION = os.environ.get("WPGYM_VERSION") or ("67.8.0" if MODE == "vuln" else "68.0")
TITLE = "Simple Gym Tracker" if MODE == "other" else "WPGYM - Wordpress Gym Management System"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/wp-content/plugins/gym-management/readme.txt":
            code, body = 200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION)
        else:
            code, body = 404, "Not found"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
