#!/usr/bin/env python3
"""Python detection (HTTP) mock (no CVE).

GET /

PYTHON_MODE
  vuln     Server: BaseHTTP/0.6 Python/3.9.2
  noversion Server: BaseHTTP/0.6 Python (no version token, must not be reported)
  patched  Server: Apache/2.4.57 (Unix) mod_python/3.5.0 (mod_python alone must not be reported)
  echo     Server: nginx plus a body that mentions Python (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PYTHON_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return ""

    def _send(self, server, body="<html>ok</html>"):
        body = body.encode()
        self.send_response(200)
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            return self._send("BaseHTTP/0.6 Python/3.9.2")
        if MODE == "noversion":
            return self._send("BaseHTTP/0.6 Python")
        if MODE == "echo":
            return self._send("nginx", "<html>Powered by Python</html>")
        self._send("Apache/2.4.57 (Unix) mod_python/3.5.0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
