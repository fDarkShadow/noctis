#!/usr/bin/env python3
"""Server header of a Twisted web server (CVE-2024-41810).

TWISTED_MODE: vuln / patched / other.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TWISTED_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return {"vuln": "TwistedWeb/24.3.0", "patched": "TwistedWeb/24.7.0"}.get(MODE, "nginx/1.24.0")

    def do_GET(self):
        data = b"<html>hi</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
