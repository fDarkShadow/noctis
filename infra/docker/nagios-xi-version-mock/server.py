#!/usr/bin/env python3
"""Nagios XI login page (CVE-2024-13994). XI_VERSION: hidden version field. PREFIX: web path. OTHER: another product."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("XI_VERSION", "2024R1.1.2")
PREFIX = os.environ.get("PREFIX", "/nagiosxi")
NAME = "Some Monitor" if os.environ.get("OTHER") else "Nagios XI"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] != PREFIX + "/login.php":
            self._send(404, "Not found")
            return
        self._send(200, "<html><head><title>Login &middot; %s</title></head><body><a>%s</a><form method='post'>"
                   "<input type=\"hidden\" name=\"version\" value=\"%s\"></form></body></html>" % (NAME, NAME, VERSION))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
