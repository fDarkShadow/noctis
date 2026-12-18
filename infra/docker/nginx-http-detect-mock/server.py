#!/usr/bin/env python3
"""nginx web server detection mock (no CVE).

GET /, GET /index.php

NGINX_MODE
  vuln     Server: nginx/1.18.0 on every path
  ctx      Server: nginx on /, Server: nginx/1.24.0 on /index.php
  patched  Server: Apache/2.4.57
  echo     Server: openresty/1.21.4 plus a body that mentions nginx (must not be reported)
  partial  X-Powered-By: nginx only, no Server header
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NGINX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return ""

    def _send(self, server, body="<html>ok</html>", extra=None):
        body = body.encode()
        self.send_response(200)
        if server:
            self.send_header("Server", server)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln":
            return self._send("nginx/1.18.0")
        if MODE == "ctx":
            return self._send("nginx/1.24.0" if path == "/index.php" else "nginx")
        if MODE == "echo":
            return self._send("openresty/1.21.4", "<html>Welcome to nginx!</html>")
        if MODE == "partial":
            return self._send(None, extra={"X-Powered-By": "nginx"})
        self._send("Apache/2.4.57")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
