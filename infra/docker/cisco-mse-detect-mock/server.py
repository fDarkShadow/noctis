#!/usr/bin/env python3
"""Cisco Mobility Services Engine detection mock (no CVE).

GET /api/config/v1/version/image   cmx_image_version / cmx_rpm_versions JSON
GET /mseui/                        "Sign in - Cisco MSE" page

CISCO_MSE_MODE
  vuln     both endpoints answer
  ui_only  only /mseui/ answers (second NASL branch)
  patched  neither is served (404)
  echo     every path returns the sign-in page (control must suppress it)
  partial  200 pages without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CISCO_MSE_MODE", "patched")
API = '{"cmx_image_version":"10.6.3-92","cmx_rpm_versions":["cisco_cmx_wips-10.6.3-92.noarch","cisco_cmx_core-10.6.3-92"]}'
UI = "<html><head><title>Sign in - Cisco MSE</title></head><body>Cisco Mobility Services Engine</body></html>"
PLAIN = "<html><head><title>Welcome</title></head></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, UI)
        if path == "/api/config/v1/version/image":
            if MODE == "vuln":
                return self._send(200, API, "application/json")
            if MODE == "partial":
                return self._send(200, "{}", "application/json")
        if path == "/mseui/":
            if MODE in ("vuln", "ui_only"):
                return self._send(200, UI)
            if MODE == "partial":
                return self._send(200, PLAIN)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
