#!/usr/bin/env python3
"""DirectAdmin: the Server header of the login page. MOCK_HIDE=1 hides the version (show_info_in_header=0)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER", "") == "1"  # another product: nothing may be reported
HIDE = os.environ.get("MOCK_HIDE", "") == "1"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        if OTHER:
            return "nginx/1.680"
        if HIDE:
            return "DirectAdmin Daemon"
        return "DirectAdmin Daemon v%s Registered to Noctis Lab" % ("1.680" if VULN else "1.681")

    def do_GET(self):
        body = b"<html><title>DirectAdmin Login</title></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
