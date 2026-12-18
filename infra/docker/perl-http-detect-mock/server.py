#!/usr/bin/env python3
"""Perl detection (HTTP) mock (no CVE).

GET /

PERL_MODE
  vuln     Server: Apache/2.4.6 (CentOS) Perl/v5.16.3
  noversion Server: Apache/2.4.6 Perl
  patched  Server: Apache/2.4.57 (Unix) mod_perl/2.0.12 (mod_perl alone must not be reported)
  echo     Server: nginx plus a body that mentions Perl (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PERL_MODE", "patched")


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
            return self._send("Apache/2.4.6 (CentOS) Perl/v5.16.3")
        if MODE == "noversion":
            return self._send("Apache/2.4.6 Perl")
        if MODE == "echo":
            return self._send("nginx", "<html>Powered by Perl</html>")
        self._send("Apache/2.4.57 (Unix) mod_perl/2.0.12")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
