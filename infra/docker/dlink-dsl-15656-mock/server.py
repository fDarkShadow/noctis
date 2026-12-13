#!/usr/bin/env python3
"""D-Link DSL-2875AL/2877AL mock — index.asp credential disclosure (CVE-2019-15656).

DSL15656_MODE=vuln     /cgi-bin/index.asp embeds the admin account in JavaScript.
DSL15656_MODE=patched  the login page carries no credentials.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("DSL15656_MODE", "patched") == "vuln"

PAGE = "<html><head><title>DSL-2875AL</title></head><body>Login<script>%s</script></body></html>"
LEAK = "var username_v = 'admin';\nvar password_v = 'mock-not-a-real-secret';"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/cgi-bin/index.asp":
            self._send(200, PAGE % (LEAK if VULN_MODE else ""))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
