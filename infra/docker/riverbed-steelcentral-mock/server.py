#!/usr/bin/env python3
"""Riverbed SteelCentral web interface mock (no CVE).

GET /                      title page
GET /api/common/1.0/info   device attributes

RIVERBED_MODE
  vuln     title page + info reply
  patched  nothing served (404)
  echo     every path returns the info reply (control must suppress it)
  partial  title page, info reply without the attributes (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("RIVERBED_MODE", "patched")
ROOT = "<html><head><title>Riverbed Technology, Inc.</title></head><body>SteelCentral</body></html>"
INFO = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><info device_name=\"cascade-express-VE\" model=\"SCNE-VE-00470\" serial=\"N/A\" sw_version=\"10.8.7 (release 20160106_1504)\"/>"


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
            return self._send(200, ROOT + INFO)
        if MODE in ("vuln", "partial"):
            if path == "/":
                return self._send(200, ROOT)
            if path == "/api/common/1.0/info":
                return self._send(200, INFO if MODE == "vuln" else "<info/>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
