#!/usr/bin/env python3
"""Cisco APIC Detection mock (no CVE).

GET /                                   page titled APIC
GET /insieme/stromboli/meta/Version.js  version object

CISCO_APIC_MODE
  vuln     both markers
  patched  nothing served (404)
  echo     every path returns the Version.js body (control must suppress it)
  partial  front page only, Version.js 404 (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CISCO_APIC_MODE", "patched")
FRONT = "<html><head><title>APIC</title></head><body>Loading</body></html>"
VERSION = "Ext.define('insieme.stromboli.meta.Version', { versionString: '1.2(1i)' });"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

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
            return self._send(200, FRONT if path == "/" else VERSION)
        if MODE in ("vuln", "partial") and path == "/":
            return self._send(200, FRONT)
        if MODE == "vuln" and path == "/insieme/stromboli/meta/Version.js":
            return self._send(200, VERSION)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
