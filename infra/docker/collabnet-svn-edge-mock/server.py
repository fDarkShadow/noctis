#!/usr/bin/env python3
"""CollabNet Subversion Edge login page mock. CS_MODE: vuln (release 4.0.11, under /csvn), patched (5.0.1)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VERSION = "4.0.11" if os.environ.get("CS_MODE", "patched") == "vuln" else "5.0.1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/csvn/login/auth":
            return self._send(200, "<html><head><title>Login</title></head><body><h1>CollabNet Subversion Edge Login</h1>"
                              "<div class=\"footer\"><span>Release: %s</span></div></body></html>" % VERSION)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
