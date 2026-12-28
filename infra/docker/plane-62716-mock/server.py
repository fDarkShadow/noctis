#!/usr/bin/env python3
"""Plane (CVE-2025-62716). vuln: 1.0.0. patched: 1.1.0.
MOCK_VARIANT: commercial (another edition with its own numbering), other (another application)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("PLANE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/api/instances/" and VARIANT != "other":
            edition = "PLANE_ENTERPRISE" if VARIANT == "commercial" else "PLANE_COMMUNITY"
            version = "v1.0.0" if VULN else "1.1.0"
            body = ('{"config":{"is_magic_login_enabled":true},"instance":{"current_version":"%s",'
                    '"edition":"%s"}}' % (version, edition))
            return self._send(200, body, "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
