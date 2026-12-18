#!/usr/bin/env python3
"""OpenSSL detection (HTTP) mock (no CVE).

GET /

OPENSSL_MODE
  vuln     Server: Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips
  noversion Server: Apache/2.4.6 OpenSSL
  patched  Server: Apache/2.4.57
  echo     Server: nginx plus a body that mentions OpenSSL (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPENSSL_MODE", "patched")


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
            return self._send("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips")
        if MODE == "noversion":
            return self._send("Apache/2.4.6 OpenSSL")
        if MODE == "echo":
            return self._send("nginx", "<html>Powered by OpenSSL</html>")
        self._send("Apache/2.4.57")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
