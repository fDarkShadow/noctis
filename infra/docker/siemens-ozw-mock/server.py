#!/usr/bin/env python3
"""Siemens OZW672 Web API version mock (CVE-2025-26389, CVE-2025-26390).

SIEMENS_OZW_MODE:
  vuln     Siemens web server header, /api/version.json reports interface 1.2.0 (firmware before V6.0)
  patched  same, interface 1.3.0 (firmware V6.0)
  other    an unrelated server returning the same JSON with 1.2.0 and another Server header
  denied   Siemens header, the version call is refused (no session)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SIEMENS_OZW_MODE", "patched")
VERSION = "1.3.0" if MODE == "patched" else "1.2.0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "nginx" if MODE == "other" else "Siemens Switzerland Ltd."

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/api/version.json":
            self._send(404, "Not Found", "text/plain")
            return
        if MODE == "denied":
            self._send(200, '{"Result": {"Success": "false", "Error": {"Nr": 2, "Txt": "session id not valid"}}}')
            return
        self._send(200, '{\n\t"Version": "%s",\n\t"Result": {\n\t\t"Success": "true"\n\t}\n}\n' % VERSION)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
