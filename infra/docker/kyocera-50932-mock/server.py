#!/usr/bin/env python3
"""Kyocera Command Center RX mock (CVE-2022-50932), reply shape from the public advisory (EDB-50738).

MOCK_VARIANT=catchall returns a passwd file for every path."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("KYOCERA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    server_version = "KM-MFP-http/V0.0.1"
    sys_version = ""

    def do_GET(self):
        passwd = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/bin/sh\n"
        if VARIANT == "catchall" or (VULN and self.path.startswith("/js/../") and self.path.endswith("/etc/passwd%00.jpg")):
            return self._send(200, passwd, "image/jpeg")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
