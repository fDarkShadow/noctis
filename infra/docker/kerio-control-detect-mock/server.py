#!/usr/bin/env python3
"""Kerio Control web interface mock (no CVE).

KERIOCTL_MODE
  vuln     /login: Server header Kerio Control Embedded Web Server + kerio.engine page; webAssist.js carries the version
  page     /login: kerio.engine page, generic Server header
  patched  404 everywhere
  echo     every path returns the kerio.engine page, generic Server header (control must suppress it)
  partial  /login 200 without the markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("KERIOCTL_MODE", "patched")
PAGE = (
    "<html><head><title>Kerio Control</title><script>var kerio = kerio || {};"
    "kerio.engine = {};</script></head><body>Login</body></html>"
)
JS = "function WebAssist(){ this.k_version = '9.3.5-4912'; }"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "vuln":
            return "Kerio Control Embedded Web Server"
        return "nginx"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE in ("vuln", "page") and path == "/login":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/weblib/int/webAssist/webAssist.js":
            return self._send(200, JS)
        if MODE == "partial" and path == "/login":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
